using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Internal;
using SecretKit.Infisical.Internal.Rotation;

namespace SecretKit.Infisical.Tests;

public sealed class RotationOutcomeTests
{
    private const string Id = "bb4b7959-a8ef-493f-a2c1-807b3be3aa71";
    private const string OtherId = "7dd128d5-fedd-445f-aaef-6aec4bb35335";

    [Test]
    public async Task RotationShutdownRequiresAsyncDisposal()
    {
        var contract = typeof(InfisicalRotationClient);
        await Assert.That(typeof(IAsyncDisposable).IsAssignableFrom(contract)).IsTrue();
        await Assert.That(typeof(IDisposable).IsAssignableFrom(contract)).IsFalse();
        await Assert.That(contract.GetMethod("Dispose", Type.EmptyTypes)).IsNull();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task AcquisitionFaultIsSanitizedBeforeAnyDispatch(bool io)
    {
        using var wire = new RotationWire();
        using var http = new HttpClient(wire);
        using var tokens = new Tokens
        {
            AcquisitionFault = io
            ? new IOException("protected-acquisition-canary")
            : new HttpRequestException("protected-acquisition-canary")
        };
        await using var clientConnection = Connection(http, tokens);
        await using var client = new InfisicalRotationClient(clientConnection,
            new(clientConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        var receipt = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
        await Assert.That((await client.RotateSecretsAsync(target, receipt)).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That((await client.GetAsync(target)).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That((await client.ListAsync(new(client.Authority,
            new InfisicalRotationScope("private-project")))).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(receipt.Dispatch).IsEqualTo(InfisicalRotationDispatch.NotDispatched);
        await Assert.That(wire.Requests).IsEqualTo(0);
    }

    [Test]
    public async Task AcquisitionCancellationRemainsCallerCancellation()
    {
        using var wire = new RotationWire();
        using var http = new HttpClient(wire);
        using var cancellation = new CancellationTokenSource();
        using var tokens = new Tokens
        {
            OnAcquire = cancellation.Cancel,
            AcquisitionFault = new OperationCanceledException("protected-cancellation-canary")
        };
        await using var clientConnection = Connection(http, tokens);
        await using var client = new InfisicalRotationClient(clientConnection,
            new(clientConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        var receipt = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
        try
        {
            await client.RotateSecretsAsync(target, receipt, cancellationToken: cancellation.Token);
            throw new InvalidOperationException("Expected caller cancellation.");
        }
        catch (OperationCanceledException exception)
        {
            await Assert.That(exception.CancellationToken).IsEqualTo(cancellation.Token);
            await Assert.That(exception.ToString().Contains("protected-cancellation-canary", StringComparison.Ordinal)).IsFalse();
        }
        await Assert.That(receipt.Dispatch).IsEqualTo(InfisicalRotationDispatch.NotDispatched);
        await Assert.That(wire.Requests).IsEqualTo(0);
    }

    [Test]
    [Arguments("unsuccessful")]
    [Arguments("http")]
    [Arguments("io")]
    public async Task CancellationWinsReleasedAcquisitionFailureWithoutDispatch(string failure)
    {
        foreach (string operation in new[] { "get", "list", "rotate", "automatic" })
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            using var cancellation = new CancellationTokenSource();
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var acquisition = new TaskCompletionSource<SecretOutcome<InfisicalAccessToken>>(
                TaskCreationOptions.RunContinuationsAsynchronously);
            using var wire = new RotationWire();
            using var http = new HttpClient(wire);
            using var tokens = new Tokens
            {
                OnAcquire = () => entered.TrySetResult(),
                PendingAcquisition = acquisition.Task
            };
            await using var clientConnection = Connection(http, tokens);
            await using var client = new InfisicalRotationClient(clientConnection,
                new(clientConnection.Authority, tokens, "private-project"));
            var target = Target(client);
            var receipt = new InfisicalRotationReceipt(target, operation == "automatic" ?
                InfisicalRotationAction.EnableAutomaticRotation : InfisicalRotationAction.RotateSecrets);
            Task pending = operation switch
            {
                "get" => client.GetAsync(target, cancellation.Token).AsTask(),
                "list" => client.ListAsync(new(client.Authority,
                    new InfisicalRotationScope("private-project")), cancellationToken: cancellation.Token).AsTask(),
                "rotate" => client.RotateSecretsAsync(target, receipt, cancellationToken: cancellation.Token).AsTask(),
                _ => client.SetAutomaticRotationAsync(target, enabled: true, receipt,
                    cancellationToken: cancellation.Token).AsTask()
            };
            await entered.Task.WaitAsync(deadline.Token);
            cancellation.Cancel();
            if (failure == "unsuccessful")
                acquisition.SetResult(SecretOutcome<InfisicalAccessToken>.Failure(new SecretError(SecretErrorCode.Denied)));
            else
                acquisition.SetException(failure == "http" ?
                    new HttpRequestException("protected-acquisition-canary") :
                    new IOException("protected-acquisition-canary"));
            try
            {
                await pending.WaitAsync(deadline.Token);
                throw new InvalidOperationException("Expected caller cancellation.");
            }
            catch (OperationCanceledException exception)
            {
                await Assert.That(exception.CancellationToken).IsEqualTo(cancellation.Token);
                await Assert.That(exception.ToString().Contains("protected-acquisition-canary",
                    StringComparison.Ordinal)).IsFalse();
            }
            await Assert.That(receipt.Dispatch).IsEqualTo(InfisicalRotationDispatch.NotDispatched);
            await Assert.That(wire.Requests).IsEqualTo(0);
        }
    }

    [Test]
    public async Task EveryCurrentProfileUsesItsNativeRoutesAndObservedSetting()
    {
        foreach (var profile in Enum.GetValues<InfisicalRotationProfile>())
        {
            using var wire = new RotationWire(profile);
            using var http = new HttpClient(wire);
            using var tokens = new Tokens();
            await using var clientConnection = Connection(http, tokens);
            await using var client = new InfisicalRotationClient(clientConnection,
                new(clientConnection.Authority, tokens, "private-project"));
            var target = Target(client, profile);
            var list = (await client.ListAsync(new(client.Authority, new InfisicalRotationScope("private-project")))).Value;
            await Assert.That(list.Items.Single().Address.Profile).IsEqualTo(profile);
            var initial = (await client.GetAsync(target)).Value;
            await Assert.That(initial.Address.Profile).IsEqualTo(profile);
            var trigger = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
            var pending = (await client.RotateSecretsAsync(target, trigger)).Value;
            await Assert.That(pending.NativeStatus).IsEqualTo("pending");
            await Assert.That(trigger.Dispatch).IsEqualTo(InfisicalRotationDispatch.ResponseObserved);
            await Assert.That(trigger.Effect).IsEqualTo(InfisicalRotationEffect.AcceptedPending);
            await Assert.That(wire.Rotations).IsEqualTo(1);
            await Assert.That(pending.Address.Profile).IsEqualTo(profile);
            await Assert.That((await client.RotateSecretsAsync(target, trigger)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
            await Assert.That(wire.Rotations).IsEqualTo(1);
            foreach (bool enabled in new[] { false, true })
            {
                var receipt = new InfisicalRotationReceipt(target, enabled ?
                    InfisicalRotationAction.EnableAutomaticRotation : InfisicalRotationAction.DisableAutomaticRotation);
                await Assert.That((await client.SetAutomaticRotationAsync(target, enabled, receipt)).Value.AutoRotationEnabled)
                    .IsEqualTo((bool?)enabled);
                await Assert.That(wire.Enabled).IsEqualTo(enabled);
                await Assert.That(receipt.Effect).IsEqualTo(InfisicalRotationEffect.AutomaticRotationSettingApplied);
            }
            await Assert.That(wire.UnexpectedOperation).IsFalse();
        }
    }

    [Test]
    [Arguments("pending")]
    [Arguments("failed")]
    [Arguments("success")]
    [Arguments("future-provider-state")]
    public async Task OpenNativeStatusIsPreservedWithoutInventingCompletionOrAttribution(string status)
    {
        using var wire = new RotationWire { Status = status };
        using var http = new HttpClient(wire);
        using var tokens = new Tokens();
        await using var clientConnection = Connection(http, tokens);
        await using var client = new InfisicalRotationClient(clientConnection,
            new(clientConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        var observed = (await client.GetAsync(target)).Value;
        await Assert.That(observed.NativeStatus).IsEqualTo(status);
        await Assert.That(observed.LastJobId).IsEqualTo("job-private");
        await Assert.That(wire.Rotations).IsEqualTo(0);
        await Assert.That(observed.LastRotationManual).IsTrue();
    }

    [Test]
    public async Task ListIsBoundedSingleObservationWithoutPagingOrMutations()
    {
        using var wire = new RotationWire { ListCount = 2 };
        using var http = new HttpClient(wire);
        using var tokens = new Tokens();
        await using var clientConnection = Connection(http, tokens);
        await using var client = new InfisicalRotationClient(clientConnection,
            new(clientConnection.Authority, tokens, "private-project"));
        var scope = new SecretReference(client.Authority, new InfisicalRotationScope("private-project"));
        var result = (await client.ListAsync(scope, 1)).Value;
        await Assert.That(result.IsComplete).IsFalse();
        await Assert.That(result.Items.Count).IsEqualTo(1);
        await Assert.That((await client.ListAsync(scope, 2)).Value.IsComplete).IsTrue();
        await Assert.That(wire.Rotations).IsEqualTo(0);
        await Assert.That(wire.Requests).IsEqualTo(2);
        await Assert.That(wire.UnexpectedOperation).IsFalse();
    }

    [Test]
    [Arguments("projectId", 1)]
    [Arguments("projectId", 2)]
    [Arguments("id", 1)]
    [Arguments("id", 2)]
    public async Task ListValidatesScopeAndUniquenessBeyondTheReturnedPrefix(string field, int maximumItems)
    {
        var first = RotationWire.Sample(InfisicalRotationProfile.PostgresCredentials, Id, status: "success", enabled: true);
        var second = RotationWire.Sample(InfisicalRotationProfile.PostgresCredentials, id: OtherId, status: "success", enabled: true);
        second[field] = field == "id" ? Id : "foreign-project";
        using var wire = new RotationWire
        {
            RawBody = JsonSerializer.Serialize(new { secretRotations = new[] { first, second } })
        };
        using var http = new HttpClient(wire);
        using var tokens = new Tokens();
        await using var clientConnection = Connection(http, tokens);
        await using var client = new InfisicalRotationClient(clientConnection,
            new(clientConnection.Authority, tokens, "private-project"));
        var scope = new SecretReference(client.Authority, new InfisicalRotationScope("private-project"));

        var result = await client.ListAsync(scope, maximumItems);

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.UncertainResponse);
    }

    [Test]
    public async Task ScopeReceiptActionAndMandatoryPreconditionsFailBeforeToken()
    {
        using var wire = new RotationWire();
        using var http = new HttpClient(wire);
        using var tokens = new Tokens { Forbidden = true };
        await using var clientConnection = Connection(http, tokens);
        await using var client = new InfisicalRotationClient(clientConnection,
            new(clientConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        var trigger = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
        var sameCoordinates = Target(client);
        await Assert.That((await client.RotateSecretsAsync(sameCoordinates, trigger)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That((await client.SetAutomaticRotationAsync(target, enabled: false, trigger)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        foreach (var condition in new[] { InfisicalRotationPrecondition.RequireCompareAndSwap,
            InfisicalRotationPrecondition.RequireIdempotency })
        {
            await Assert.That((await client.RotateSecretsAsync(target, trigger, condition)).Error?.Category).IsEqualTo(SecretErrorCategory.Unsupported);
        }
        var otherProject = new SecretReference(client.Authority,
            new InfisicalRotationAddress(projectId: "other-project", environment: "private-env", path: "/private-path",
                InfisicalRotationProfile.PostgresCredentials, Id));
        await Assert.That((await client.GetAsync(otherProject)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        var otherInstance = new SecretReference(new SecretAuthority(), target.Address);
        await Assert.That((await client.GetAsync(otherInstance)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await using var scopedConnection = Connection(http, tokens);
        await using var scoped = new InfisicalRotationClient(scopedConnection,
            new(scopedConnection.Authority, tokens, projectId: "private-project", environment: "different-env", folder: "/different-path"));
        await Assert.That((await scoped.GetAsync(Target(scoped))).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That((await scoped.ListAsync(new(scoped.Authority, new InfisicalRotationScope("private-project")))).Error?.Category)
            .IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That((await client.ListAsync(new(client.Authority, new InfisicalRotationScope("private-project")), 0)).Error?.Category)
            .IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That((await client.ListAsync(new(client.Authority, new InfisicalRotationScope("private-project")), 4097)).Error?.Category)
            .IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(trigger.Dispatch).IsEqualTo(InfisicalRotationDispatch.NotDispatched);
        await Assert.That(wire.Requests).IsEqualTo(0);
    }

    [Test]
    [Arguments(400, SecretErrorCategory.Invalid, InfisicalRotationDispatch.Rejected)]
    [Arguments(401, SecretErrorCategory.Denied, InfisicalRotationDispatch.Rejected)]
    [Arguments(403, SecretErrorCategory.Denied, InfisicalRotationDispatch.Rejected)]
    [Arguments(404, SecretErrorCategory.Unknown, InfisicalRotationDispatch.Rejected)]
    [Arguments(409, SecretErrorCategory.Conflict, InfisicalRotationDispatch.Rejected)]
    [Arguments(422, SecretErrorCategory.Invalid, InfisicalRotationDispatch.Rejected)]
    [Arguments(429, SecretErrorCategory.Unknown, InfisicalRotationDispatch.ResponseUnknown)]
    [Arguments(500, SecretErrorCategory.Unknown, InfisicalRotationDispatch.ResponseUnknown)]
    [Arguments(202, SecretErrorCategory.Unknown, InfisicalRotationDispatch.ResponseUnknown)]
    [Arguments(302, SecretErrorCategory.Unknown, InfisicalRotationDispatch.ResponseUnknown)]
    public async Task HttpFailureCannotBecomeProviderApplied(int code, SecretErrorCategory? expected,
        InfisicalRotationDispatch dispatch)
    {
        using var wire = new RotationWire { ResponseCode = code };
        using var http = new HttpClient(wire);
        using var tokens = new Tokens();
        await using var clientConnection = Connection(http, tokens);
        await using var client = new InfisicalRotationClient(clientConnection,
            new(clientConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        var receipt = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
        await Assert.That((await client.RotateSecretsAsync(target, receipt)).Error?.Category).IsEqualTo(expected);
        await Assert.That(receipt.Dispatch).IsEqualTo(dispatch);
        await Assert.That(receipt.Effect).IsEqualTo(InfisicalRotationEffect.Unknown);
        await Assert.That(receipt.ResponseProgress is null).IsTrue();
        await Assert.That(wire.Rotations).IsEqualTo(0);
    }

    [Test]
    [Arguments("rotationInterval", "\"not-a-number\"")]
    [Arguments("parameters", "{\"username1\":\"only-one-account\"}")]
    [Arguments("secretsMapping", "{\"username\":\"mapping\",\"password\":\"\"}")]
    [Arguments("connection", "{\"id\":\"7dd128d5-fedd-445f-aaef-6aec4bb35335\",\"name\":\"selected\",\"app\":\"mysql\"}")]
    [Arguments("rotateAtUtc", "{\"hours\":24,\"minutes\":0}")]
    [Arguments("projectId", "\"wrong-project\"")]
    [Arguments("id", "\"7dd128d5-fedd-445f-aaef-6aec4bb35335\"")]
    [Arguments("type", "\"redis-credentials\"")]
    [Arguments("type", "\"POSTGRES-CREDENTIALS\"")]
    [Arguments("type", "\"unknown-provider-profile\"")]
    [Arguments("environment", "{\"slug\":\"other-env\"}")]
    [Arguments("folder", "{\"path\":\"/other\"}")]
    [Arguments("rotationStatus", "null")]
    [Arguments("lastRotatedAt", "\"not-a-date\"")]
    [Arguments("isAutoRotationEnabled", "\"true\"")]
    public async Task InvalidProgressResponseLeavesCommittedMutationUnknown(string field, string replacement)
    {
        using var wire = new RotationWire { ReplacementField = field, Replacement = replacement };
        using var http = new HttpClient(wire);
        using var tokens = new Tokens();
        await using var clientConnection = Connection(http, tokens);
        await using var client = new InfisicalRotationClient(clientConnection,
            new(clientConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        var receipt = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
        await Assert.That((await client.RotateSecretsAsync(target, receipt)).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(receipt.Dispatch).IsEqualTo(InfisicalRotationDispatch.ResponseUnknown);
        await Assert.That(wire.Rotations).IsEqualTo(1);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task BodyBudgetCoversLengthHeadersAndActualStream(bool knownLength)
    {
        using var wire = new RotationWire { Oversized = true, KnownLength = knownLength };
        using var http = new HttpClient(wire);
        using var tokens = new Tokens();
        await using var clientConnection = Connection(http, tokens, responseLimit: 1024);
        await using var client = new InfisicalRotationClient(clientConnection,
            new(clientConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        var receipt = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
        await Assert.That((await client.RotateSecretsAsync(target, receipt)).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(wire.Rotations).IsEqualTo(1);
        await Assert.That(receipt.Dispatch).IsEqualTo(InfisicalRotationDispatch.ResponseUnknown);
        await Assert.That(wire.BodyDisposed).IsTrue();
    }

    [Test]
    [Arguments("{")]
    [Arguments("{\"secretRotation\":{},\"secretRotation\":{}}")]
    [Arguments("[]")]
    public async Task MalformedOrAmbiguousEnvelopeCannotBeObserved(string body)
    {
        using var wire = new RotationWire { RawBody = body };
        using var http = new HttpClient(wire);
        using var tokens = new Tokens();
        await using var clientConnection = Connection(http, tokens);
        await using var client = new InfisicalRotationClient(clientConnection,
            new(clientConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        var receipt = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
        await Assert.That((await client.RotateSecretsAsync(target, receipt)).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(receipt.Dispatch).IsEqualTo(InfisicalRotationDispatch.ResponseUnknown);
    }

    [Test]
    public async Task LostCommittedResponseIsNotReplayedOrReconciledByGet()
    {
        using var wire = new RotationWire { LoseResponse = true };
        using var http = new HttpClient(wire);
        using var tokens = new Tokens();
        await using var clientConnection = Connection(http, tokens);
        await using var client = new InfisicalRotationClient(clientConnection,
            new(clientConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        var receipt = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
        await Assert.That((await client.RotateSecretsAsync(target, receipt)).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(wire.Rotations).IsEqualTo(1);
        wire.LoseResponse = false;
        wire.Status = "success";
        await Assert.That((await client.GetAsync(target)).Value.NativeStatus).IsEqualTo("success");
        await Assert.That(receipt.Dispatch).IsEqualTo(InfisicalRotationDispatch.ResponseUnknown);
        await Assert.That(receipt.ResponseProgress is null).IsTrue();
        await Assert.That((await client.RotateSecretsAsync(target, receipt)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(wire.Rotations).IsEqualTo(1);
    }

    [Test]
    public async Task CancellationBeforeAndAfterSendRetainsExactReceiptAndNeverReplays()
    {
        using var wire = new RotationWire { HoldResponse = true };
        using var http = new HttpClient(wire);
        using var tokens = new Tokens();
        await using var clientConnection = Connection(http, tokens);
        await using var client = new InfisicalRotationClient(clientConnection,
            new(clientConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        var before = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
        using var alreadyCanceled = new CancellationTokenSource();
        alreadyCanceled.Cancel();
        await Assert.That(async () => await client.RotateSecretsAsync(target, before,
            cancellationToken: alreadyCanceled.Token)).Throws<OperationCanceledException>();
        await Assert.That(before.Dispatch).IsEqualTo(InfisicalRotationDispatch.NotDispatched);
        await Assert.That(wire.Rotations).IsEqualTo(0);
        var after = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
        using var cancellation = new CancellationTokenSource();
        Task operation = client.RotateSecretsAsync(target, after, cancellationToken: cancellation.Token).AsTask();
        await wire.Committed.Task.WaitAsync(TimeSpan.FromSeconds(5));
        cancellation.Cancel();
        await Assert.That(async () => await operation.WaitAsync(TimeSpan.FromSeconds(5))).Throws<OperationCanceledException>();
        await Assert.That(wire.Rotations).IsEqualTo(1);
        await Assert.That(after.Dispatch).IsEqualTo(InfisicalRotationDispatch.ResponseUnknown);
        await Assert.That((await client.RotateSecretsAsync(target, after)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
    }

    [Test]
    public async Task ConcurrentUseOfReceiptCannotDispatchTwice()
    {
        using var wire = new RotationWire { HoldResponse = true };
        using var http = new HttpClient(wire);
        using var tokens = new Tokens();
        await using var clientConnection = Connection(http, tokens);
        await using var client = new InfisicalRotationClient(clientConnection,
            new(clientConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        var receipt = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
        var first = client.RotateSecretsAsync(target, receipt).AsTask();
        await wire.Committed.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await Assert.That((await client.RotateSecretsAsync(target, receipt)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        wire.Release.TrySetResult();
        await Assert.That((await first.WaitAsync(TimeSpan.FromSeconds(5))).IsSuccess).IsTrue();
        await Assert.That(wire.Rotations).IsEqualTo(1);
    }

    [Test]
    public async Task RedactionOwnedCopiesAndHostTransportSurviveOperation()
    {
        using var wire = new RotationWire();
        using var http = new HttpClient(wire);
        using var tokens = new Tokens();
        await using var clientConnection = Connection(http, tokens);
        await using var client = new InfisicalRotationClient(clientConnection,
            new(clientConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        var progress = (await client.GetAsync(target)).Value;
        string serialized = JsonSerializer.Serialize(progress) + JsonSerializer.Serialize(target) +
            JsonSerializer.Serialize(new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets));
        await Assert.That(serialized.Contains("private", StringComparison.Ordinal)).IsFalse();
        await Assert.That(serialized.Contains(Id, StringComparison.Ordinal)).IsFalse();
        await Assert.That(progress.ToString().Contains("private", StringComparison.Ordinal)).IsFalse();
        await Assert.That(tokens.Source.Reveal()).IsEqualTo("private-token");
        await Assert.That(() => tokens.LastCopy!.Reveal()).Throws<ObjectDisposedException>();
        await Assert.That(progress.NativeStatus).IsEqualTo("success");
        wire.Status = "failed";
        await Assert.That((await client.GetAsync(target)).Value.NativeStatus).IsEqualTo("failed");
        await Assert.That(progress.NativeStatus).IsEqualTo("success");
        await Assert.That(wire.BodyDisposed).IsTrue();
        await Assert.That(wire.UnexpectedOperation).IsFalse();
    }

    [Test]
    public async Task SettingResponseMustActuallyObserveRequestedBoolean()
    {
        using var wire = new RotationWire { IgnoreSetting = true };
        using var http = new HttpClient(wire);
        using var tokens = new Tokens();
        await using var clientConnection = Connection(http, tokens);
        await using var client = new InfisicalRotationClient(clientConnection,
            new(clientConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        var receipt = new InfisicalRotationReceipt(target, InfisicalRotationAction.DisableAutomaticRotation);
        await Assert.That((await client.SetAutomaticRotationAsync(target, enabled: false, receipt)).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(receipt.Dispatch).IsEqualTo(InfisicalRotationDispatch.ResponseUnknown);
        await Assert.That(wire.Enabled).IsTrue();
    }

    [Test]
    public async Task TrustedOriginAndNativeInputBoundsHaveProtectedErrors()
    {
        using var wire = new RotationWire();
        using var http = new HttpClient(wire);
        using var tokens = new Tokens { Forbidden = true };
        var authority = new SecretAuthority();
        var admin = new InfisicalNativeAuthority(authority, tokens, "private-project");
        foreach (string invalid in new[]
        {
            "http://rotation.example", "https://private-user:private-pass@rotation.example",
            "https://rotation.example/private-path", "https://rotation.example?private=query"
        })
        {
            await Assert.That(() => new InfisicalConnection(new(invalid), tokens))
                .Throws<ArgumentException>();
        }
        await Assert.That(() => new InfisicalRotationAddress(projectId: new string('p', 1025), environment: "env", path: "/",
            InfisicalRotationProfile.PostgresCredentials, Id)).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalRotationAddress(projectId: "project", environment: "env", path: "/private/../path",
            InfisicalRotationProfile.PostgresCredentials, Id)).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalRotationAddress(projectId: "project", environment: "env", path: "/",
            InfisicalRotationProfile.PostgresCredentials, "private-invalid-id")).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalRotationAddress(projectId: "project", environment: "env", path: "/",
            InfisicalRotationProfile.PostgresCredentials, Id + " ")).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalRotationAddress(projectId: "project", environment: "env", path: "/",
            (InfisicalRotationProfile)999, Id)).Throws<ArgumentException>();
        await Assert.That(wire.Requests).IsEqualTo(0);
    }

    [Test]
    public async Task CancellationAtTokenReturnIsStillPreDispatchAndDisposesCopy()
    {
        using var wire = new RotationWire();
        using var http = new HttpClient(wire);
        using var cancellation = new CancellationTokenSource();
        using var tokens = new Tokens { OnIssued = cancellation.Cancel };
        await using var clientConnection = Connection(http, tokens);
        await using var client = new InfisicalRotationClient(clientConnection,
            new(clientConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        var receipt = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
        await Assert.That(async () => await client.RotateSecretsAsync(target, receipt,
            cancellationToken: cancellation.Token)).Throws<OperationCanceledException>();
        await Assert.That(receipt.Dispatch).IsEqualTo(InfisicalRotationDispatch.NotDispatched);
        await Assert.That(wire.Rotations).IsEqualTo(0);
        await Assert.That(() => tokens.LastCopy!.Reveal()).Throws<ObjectDisposedException>();
    }

    [Test]
    [Arguments("owned")]
    [Arguments("handler")]
    [Arguments("client")]
    public async Task DisposedClientRejectsEveryEntrypointBeforeCredentialsAndPreservesBorrowedResources(string transport)
    {
        using var wire = new RotationWire();
        using var http = new HttpClient(wire, disposeHandler: false);
        bool acquired = false;
        using var tokens = new Tokens { Forbidden = true, OnAcquire = () => acquired = true };
        var authority = new SecretAuthority();
        var network = transport switch
        {
            "owned" => new InfisicalNetworkOptions(),
            "handler" => new() { Transport = InfisicalTransportOptions.HostControlled(wire) },
            _ => new() { Transport = InfisicalTransportOptions.HostControlled(http) }
        };
        await using var rotationConnection = new InfisicalConnection(new("https://rotation.example"), tokens, network);
        await using var client = new InfisicalRotationClient(rotationConnection, new(rotationConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        await client.DisposeAsync();
        await client.DisposeAsync();
        await Assert.That(async () => await client.ListAsync(new(rotationConnection.Authority,
            new InfisicalRotationScope("private-project")))).Throws<ObjectDisposedException>();
        await Assert.That(async () => await client.GetAsync(target)).Throws<ObjectDisposedException>();
        var rotate = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
        await Assert.That(async () => await client.RotateSecretsAsync(target, rotate)).Throws<ObjectDisposedException>();
        var automatic = new InfisicalRotationReceipt(target, InfisicalRotationAction.EnableAutomaticRotation);
        await Assert.That(async () => await client.SetAutomaticRotationAsync(target, enabled: true, automatic))
            .Throws<ObjectDisposedException>();
        await Assert.That(acquired).IsFalse();
        await Assert.That(rotate.Dispatch).IsEqualTo(InfisicalRotationDispatch.NotDispatched);
        await Assert.That(automatic.Dispatch).IsEqualTo(InfisicalRotationDispatch.NotDispatched);
        if (transport != "owned")
        {
            using var request = new HttpRequestMessage(HttpMethod.Get,
                "https://rotation.example/api/v2/secret-rotations?projectId=private-project");
            request.Headers.Authorization = new(scheme: "Bearer", parameter: "private-token");
            using var response = await http.SendAsync(request);
            await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.OK);
        }
    }

    [Test]
    public async Task AdmittedRotationCanSettleAfterDisposalWhileLaterAdmissionIsClosed()
    {
        using var wire = new RotationWire { HoldResponse = true };
        using var http = new HttpClient(wire);
        using var tokens = new Tokens();
        await using var clientConnection = Connection(http, tokens);
        await using var client = new InfisicalRotationClient(clientConnection,
            new(clientConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        var receipt = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
        var pending = client.RotateSecretsAsync(target, receipt).AsTask();
        await wire.Committed.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Task stop = client.DisposeAsync().AsTask();
        wire.Release.SetResult();
        await stop.WaitAsync(TimeSpan.FromSeconds(10));
        var result = await pending.WaitAsync(TimeSpan.FromSeconds(10));
        await Assert.That(result.IsSuccess).IsTrue();
        await Assert.That(receipt.Effect).IsEqualTo(InfisicalRotationEffect.AcceptedPending);
        await Assert.That(wire.Rotations).IsEqualTo(1);
        await Assert.That(async () => await client.GetAsync(target)).Throws<ObjectDisposedException>();
    }

    [Test]
    public async Task DisposalAtTokenReturnPreventsDispatchAndDisposesTemporaryMaterial()
    {
        using var wire = new RotationWire();
        using var http = new HttpClient(wire);
        InfisicalRotationClient? selected = null;
        Task? stop = null;
        using var tokens = new Tokens { OnIssued = () => stop = selected!.DisposeAsync().AsTask() };
        await using var clientConnection = Connection(http, tokens);
        await using var client = new InfisicalRotationClient(clientConnection,
            new(clientConnection.Authority, tokens, "private-project"));
        selected = client;
        var target = Target(client);
        var receipt = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);

        SecretOutcome<InfisicalRotationProgress> result = await client.RotateSecretsAsync(target, receipt);
        await stop!.WaitAsync(TimeSpan.FromSeconds(10));

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(receipt.Dispatch).IsEqualTo(InfisicalRotationDispatch.NotDispatched);
        await Assert.That(wire.Requests).IsEqualTo(0);
        await Assert.That(() => tokens.LastCopy!.Reveal()).Throws<ObjectDisposedException>();
    }

    [Test]
    public async Task OwnedClientRetainsReservedTransportUntilRotationSettlement()
    {
        using var wire = new RotationWire { HoldResponse = true };
        using var tokens = new Tokens();
        var authority = new SecretAuthority();
        await using var rotationConnection = new InfisicalConnection(new("https://rotation.example"), tokens, new() { Transport = InfisicalTransportOptions.HostControlled(wire) });
        await using var client = new InfisicalRotationClient(rotationConnection, new(rotationConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        var receipt = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
        Task<SecretOutcome<InfisicalRotationProgress>> pending = client.RotateSecretsAsync(target, receipt).AsTask();
        try
        {
            await wire.Committed.Task.WaitAsync(TimeSpan.FromSeconds(10));
            Task stop = client.DisposeAsync().AsTask();
            wire.Release.TrySetResult();
            await stop.WaitAsync(TimeSpan.FromSeconds(10));

            SecretOutcome<InfisicalRotationProgress> result = await pending.WaitAsync(TimeSpan.FromSeconds(10));

            await Assert.That(result.IsSuccess).IsTrue();
            await Assert.That(receipt.Effect).IsEqualTo(InfisicalRotationEffect.AcceptedPending);
            await Assert.That(wire.Rotations).IsEqualTo(1);
        }
        finally
        {
            wire.Release.TrySetResult();
        }
    }

    [Test]
    public async Task AlreadyCanceledCallerWinsDisposedClientAdmission()
    {
        using var wire = new RotationWire();
        using var http = new HttpClient(wire);
        using var tokens = new Tokens { Forbidden = true };
        await using var clientConnection = Connection(http, tokens);
        await using var client = new InfisicalRotationClient(clientConnection,
            new(clientConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        await client.DisposeAsync();
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        await Assert.That(async () => await client.GetAsync(target, cancellation.Token))
            .Throws<OperationCanceledException>();
        await Assert.That(wire.Requests).IsEqualTo(0);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task AsyncDrainPreservesReservedOperationAndLatchesTimeout(bool timeout)
    {
        using var wire = new RotationWire { HoldResponse = true };
        using var tokens = new Tokens();
        var clock = new InfisicalTransportOwnershipTests.ShutdownClock();
        await using var rotationConnection = new InfisicalConnection(new("https://rotation.example"), tokens, new()
        {
            Transport = InfisicalTransportOptions.HostControlled(wire),
            ShutdownTimeout = TimeSpan.FromSeconds(5)
        }, clock);
        var client = new InfisicalRotationClient(rotationConnection, new(rotationConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        var receipt = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
        Task<SecretOutcome<InfisicalRotationProgress>> pending = client.RotateSecretsAsync(target, receipt).AsTask();
        try
        {
            await wire.Committed.Task.WaitAsync(TimeSpan.FromSeconds(10));
            Task stop = client.DisposeAsync().AsTask();
            await Assert.That(stop.IsCompleted).IsFalse();
            await Assert.That(async () => await client.GetAsync(target)).Throws<ObjectDisposedException>();
            if (timeout)
            {
                await clock.ShutdownArmed.Task.WaitAsync(TimeSpan.FromSeconds(10));
                clock.Advance(TimeSpan.FromSeconds(5));
                await Assert.That(async () => await stop.WaitAsync(TimeSpan.FromSeconds(10)))
                    .Throws<TimeoutException>();
                await Assert.That(pending.IsCompleted).IsFalse();
            }
            wire.Release.TrySetResult();

            SecretOutcome<InfisicalRotationProgress> result = await pending.WaitAsync(TimeSpan.FromSeconds(10));

            await Assert.That(result.IsSuccess).IsTrue();
            await Assert.That(receipt.Effect).IsEqualTo(InfisicalRotationEffect.AcceptedPending);
            if (!timeout) await stop.WaitAsync(TimeSpan.FromSeconds(10));
            await Assert.That(client.DisposeAsync().AsTask()).IsSameReferenceAs(stop);
        }
        finally
        {
            wire.Release.TrySetResult();
        }
    }

    [Test]
    public async Task ShutdownBoundsBlockedTokenCallbacksAndPreservesEventualCleanup()
    {
        using var wire = new RotationWire();
        using var tokens = new InfisicalTransportOwnershipTests.CallbackTokens();
        var clock = new InfisicalTransportOwnershipTests.ShutdownClock();
        await using var rotationConnection = new InfisicalConnection(new("https://rotation.example"), tokens, new()
        {
            Transport = InfisicalTransportOptions.HostControlled(wire),
            ShutdownTimeout = TimeSpan.FromSeconds(5)
        }, clock);
        var client = new InfisicalRotationClient(rotationConnection, new(rotationConnection.Authority, tokens, "private-project"));
        Task<SecretOutcome<InfisicalRotationProgress>> pending = client.GetAsync(Target(client)).AsTask();
        Task? stop = null;
        try
        {
            await tokens.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
            stop = client.DisposeAsync().AsTask();
            await tokens.CallbackEntered.Task.WaitAsync(TimeSpan.FromSeconds(10));
            await clock.ShutdownArmed.Task.WaitAsync(TimeSpan.FromSeconds(10));
            clock.Advance(TimeSpan.FromSeconds(5));

            await Assert.That(async () => await stop.WaitAsync(TimeSpan.FromSeconds(10))).Throws<TimeoutException>();
            await Assert.That(pending.IsCompleted).IsFalse();

            tokens.CallbackRelease.TrySetResult();
            tokens.OperationRelease.TrySetResult();
            SecretOutcome<InfisicalRotationProgress> result = await pending.WaitAsync(TimeSpan.FromSeconds(10));
            await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
            await Assert.That(wire.Requests).IsEqualTo(0);
            await Assert.That(() => tokens.LastCopy!.Reveal()).Throws<ObjectDisposedException>();
            await Assert.That(client.DisposeAsync().AsTask()).IsSameReferenceAs(stop);
        }
        finally
        {
            tokens.CallbackRelease.TrySetResult();
            tokens.OperationRelease.TrySetResult();
        }
    }

    [Test]
    [Arguments(0)]
    [Arguments(-1)]
    [Arguments(61)]
    public async Task ShutdownBudgetMustBePositiveAndAtMostOneMinute(int seconds)
    {
        using var tokens = new Tokens { Forbidden = true };
        var authority = new SecretAuthority();
        await Assert.That(() => new InfisicalConnection(new("https://rotation.example"), tokens, new() { ShutdownTimeout = TimeSpan.FromSeconds(seconds) })).Throws<ArgumentException>();
    }

    [Test]
    public async Task SafeSocketTransportSurvivesShutdownTimeoutAndClosesAfterSettlement()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var clock = new InfisicalTransportOwnershipTests.ShutdownClock();
        using var tokens = new Tokens();
        var authority = new SecretAuthority();
        var rotationConnection = new InfisicalConnection(new($"http://127.0.0.1:{port}"), tokens, new() { AllowLoopbackDevelopmentHttp = true, ShutdownTimeout = TimeSpan.FromSeconds(5) }, clock);
        var client = new InfisicalRotationClient(rotationConnection, new(rotationConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        var receipt = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
        Task<SecretOutcome<InfisicalRotationProgress>> pending = client.RotateSecretsAsync(target, receipt).AsTask();
        using System.Net.Sockets.TcpClient connection = await listener.AcceptTcpClientAsync(deadline.Token);
        await using System.Net.Sockets.NetworkStream stream = connection.GetStream();
        using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
        string? requestLine = await reader.ReadLineAsync(deadline.Token);
        await Assert.That(requestLine).IsEqualTo(
            $"POST /api/v2/secret-rotations/postgres-credentials/{Id}/rotate-secrets HTTP/1.1");
        while (await reader.ReadLineAsync(deadline.Token) is { Length: > 0 }) { }

        Task stop = rotationConnection.DisposeAsync().AsTask();
        await clock.ShutdownArmed.Task.WaitAsync(deadline.Token);
        clock.Advance(TimeSpan.FromSeconds(5));
        await Assert.That(async () => await stop.WaitAsync(deadline.Token)).Throws<TimeoutException>();
        await Assert.That(pending.IsCompleted).IsFalse();
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(new
        {
            secretRotation = RotationWire.Sample(InfisicalRotationProfile.PostgresCredentials, Id, status: "pending", enabled: true)
        });
        await stream.WriteAsync(Encoding.ASCII.GetBytes(
            $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\n\r\n"), deadline.Token);
        await stream.WriteAsync(body, deadline.Token);

        SecretOutcome<InfisicalRotationProgress> result = await pending.WaitAsync(deadline.Token);

        await Assert.That(result.IsSuccess).IsTrue();
        await Assert.That(receipt.Effect).IsEqualTo(InfisicalRotationEffect.AcceptedPending);
        // EOF is the actual owned SocketsHttpHandler cleanup, after the reserved response settled.
        await Assert.That(await stream.ReadAsync(new byte[1], deadline.Token)).IsEqualTo(0);
        await Assert.That(rotationConnection.DisposeAsync().AsTask()).IsSameReferenceAs(stop);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task DisposalWinsReleasedAcquisitionExceptionWithoutDispatch(bool io)
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var acquisition = new TaskCompletionSource<SecretOutcome<InfisicalAccessToken>>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        using var wire = new RotationWire();
        using var http = new HttpClient(wire);
        using var tokens = new Tokens
        {
            OnAcquire = () => entered.TrySetResult(),
            PendingAcquisition = acquisition.Task
        };
        await using var clientConnection = Connection(http, tokens);
        await using var client = new InfisicalRotationClient(clientConnection,
            new(clientConnection.Authority, tokens, "private-project"));
        var target = Target(client);
        var receipt = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
        Task<SecretOutcome<InfisicalRotationProgress>> pending = client.RotateSecretsAsync(target, receipt).AsTask();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Task stop = client.DisposeAsync().AsTask();
        acquisition.SetException(io
            ? new IOException("protected-acquisition-canary")
            : new HttpRequestException("protected-acquisition-canary"));

        SecretOutcome<InfisicalRotationProgress> result = await pending.WaitAsync(TimeSpan.FromSeconds(5));
        await stop.WaitAsync(TimeSpan.FromSeconds(5));

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(receipt.Dispatch).IsEqualTo(InfisicalRotationDispatch.NotDispatched);
        await Assert.That(wire.Requests).IsEqualTo(0);
    }

    [Test]
    public async Task RotationCompletionListenerCanSynchronouslyDisposeItsEmittingClient()
    {
        using var wire = new RotationWire();
        using var tokens = new Tokens();
        var clock = new InfisicalTransportOwnershipTests.ShutdownClock();
        await using var rotationConnection = new InfisicalConnection(new("https://rotation.example"), tokens, new()
        {
            Transport = InfisicalTransportOptions.HostControlled(wire),
            ShutdownTimeout = TimeSpan.FromSeconds(5)
        }, clock);
        await using var client = new InfisicalRotationClient(rotationConnection, new(rotationConnection.Authority, tokens, "private-project"));
        using var parent = new Activity("rotation-completion-disposal").Start();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Exception? callbackFailure = null;
        Task? disposal = null;
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == "SecretKit.Infisical",
            Sample = (ref ActivityCreationOptions<ActivityContext> options) =>
                options.Parent.SpanId == parent.SpanId ? ActivitySamplingResult.AllData : ActivitySamplingResult.None,
            ActivityStopped = activity =>
            {
                if (activity.ParentSpanId != parent.SpanId ||
                    activity.GetTagItem("operation")?.ToString() != nameof(InfisicalOperation.Rotation)) return;
                disposal = client.DisposeAsync().AsTask();
                entered.TrySetResult();
                try { disposal.GetAwaiter().GetResult(); }
                catch (Exception exception) { callbackFailure = exception; }
            }
        };
        ActivitySource.AddActivityListener(listener);
        var target = Target(client);
        var receipt = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
        Task<SecretOutcome<InfisicalRotationProgress>> pending = client.RotateSecretsAsync(target, receipt).AsTask();
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            SecretOutcome<InfisicalRotationProgress> result = await pending.WaitAsync(TimeSpan.FromSeconds(2));
            await Assert.That(result.IsSuccess).IsTrue();
            await Assert.That(callbackFailure).IsNull();
            await Assert.That(receipt.Effect).IsEqualTo(InfisicalRotationEffect.AcceptedPending);
            await Assert.That(client.DisposeAsync().AsTask()).IsSameReferenceAs(disposal);
        }
        finally
        {
            // Release the baseline ownership cycle after the test's safety timeout.
            clock.Advance(TimeSpan.FromSeconds(5));
            await pending.WaitAsync(TimeSpan.FromSeconds(5));
        }
    }

    private static InfisicalConnection Connection(HttpClient http, Tokens tokens, int responseLimit = 4096) =>
        new(new Uri("https://rotation.example"), tokens,
            new() { Transport = InfisicalTransportOptions.HostControlled(http), MaximumResponseBytes = responseLimit });

    private static SecretReference Target(InfisicalRotationClient client,
        InfisicalRotationProfile profile = InfisicalRotationProfile.PostgresCredentials) =>
        new(client.Authority, new InfisicalRotationAddress(projectId: "private-project", environment: "private-env", path: "/private-path", profile, Id));

    private sealed class Tokens : IInfisicalTokenSource, IDisposable
    {
        internal SecretMaterial Source { get; } = SecretMaterial.FromText("private-token");
        internal SecretMaterial? LastCopy { get; private set; }
        internal bool Forbidden { get; init; }
        internal Action? OnIssued { get; init; }
        internal Action? OnAcquire { get; init; }
        internal Exception? AcquisitionFault { get; init; }
        internal Task<SecretOutcome<InfisicalAccessToken>>? PendingAcquisition { get; init; }
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            OnAcquire?.Invoke();
            if (PendingAcquisition is { } pending) return new(pending);
            if (AcquisitionFault is { } fault) throw fault;
            if (Forbidden)
            {
                throw new InvalidOperationException("Forbidden credential acquisition.");
            }
            LastCopy = Source.Copy();
            OnIssued?.Invoke();
            return ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(new(LastCopy)));
        }
        public void Dispose() => Source.Dispose();
    }

    /// <summary>Managed wire fixture with committed provider state and exact event barriers.</summary>
    private sealed class RotationWire(InfisicalRotationProfile profile = InfisicalRotationProfile.PostgresCredentials)
        : HttpMessageHandler
    {
        internal string Status { get; set; } = "success";
        internal bool Enabled { get; private set; } = true;
        internal int Rotations { get; private set; }
        internal int Requests { get; private set; }
        internal bool UnexpectedOperation { get; private set; }
        internal int ResponseCode { get; init; } = 200;
        internal bool LoseResponse { get; set; }
        internal bool HoldResponse { get; init; }
        internal bool Oversized { get; init; }
        internal bool KnownLength { get; init; }
        internal bool IgnoreSetting { get; init; }
        internal bool BodyDisposed { get; private set; }
        internal int ListCount { get; init; } = 1;
        internal string? ReplacementField { get; init; }
        internal string? Replacement { get; init; }
        internal string? RawBody { get; init; }
        internal TaskCompletionSource Committed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            string collection = "/api/v2/secret-rotations";
            string native = collection + "/" + RotationProjection.WireProfile(profile) + "/" + Id;
            string? path = request.RequestUri?.AbsolutePath;
            bool list = request.Method == HttpMethod.Get && path == collection &&
                request.RequestUri?.Query == "?projectId=private-project";
            if (request.RequestUri?.GetLeftPart(UriPartial.Authority) != "https://rotation.example" ||
                request.Headers.Authorization?.Parameter != "private-token")
            {
                throw new InvalidOperationException("Unexpected origin or authority.");
            }
            if (ResponseCode != 200)
            {
                return new((HttpStatusCode)ResponseCode) { Content = new StringContent("private-provider-error") };
            }
            if (request.Method == HttpMethod.Post && path == native + "/rotate-secrets")
            {
                if (request.Content is not null &&
                    (await request.Content.ReadAsByteArrayAsync(cancellationToken)).Length != 0)
                {
                    throw new InvalidOperationException("Trigger has no published body.");
                }
                Rotations++;
                Status = "pending";
                Committed.TrySetResult();
                if (LoseResponse)
                {
                    throw new HttpRequestException("private-coordinates-and-credentials");
                }
                if (HoldResponse)
                {
                    await Release.Task.WaitAsync(cancellationToken);
                }
            }
            else if (request.Method == HttpMethod.Patch && path == native)
            {
                using var payload = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(cancellationToken));
                if (payload.RootElement.EnumerateObject().Count() != 1)
                {
                    throw new InvalidOperationException("Only enablement may be changed.");
                }
                bool requested = payload.RootElement.GetProperty("isAutoRotationEnabled").GetBoolean();
                if (!IgnoreSetting)
                {
                    Enabled = requested;
                }
            }
            else if (!(list || (request.Method == HttpMethod.Get && path == native)))
            {
                UnexpectedOperation = true;
                throw new InvalidOperationException("Unexpected operation; no runtime, lease, restart or reconciliation routes.");
            }
            string body = RawBody ?? JsonSerializer.Serialize(list ?
                new Dictionary<string, object>
                {
                    ["secretRotations"] = Enumerable.Range(start: 0, count: ListCount)
                    .Select(index => Rotation(index == 0 ? Id : OtherId)).ToArray()
                } :
                new Dictionary<string, object> { ["secretRotation"] = Rotation(Id) });
            if (Oversized)
            {
                body += new string(' ', 8192);
            }
            byte[] bodyBytes = Encoding.UTF8.GetBytes(body);
            HttpContent content = new StreamContent(new BodyStream(bodyBytes, () => BodyDisposed = true));
            if (KnownLength)
            {
                content.Headers.ContentLength = bodyBytes.Length;
            }
            content.Headers.ContentType = new("application/json");
            return new(HttpStatusCode.OK) { Content = content };
        }

        private static (string App, object Parameters, object Mapping) ProfileFixture(InfisicalRotationProfile selected) => selected switch
        {
            InfisicalRotationProfile.PostgresCredentials =>
                ("postgres", new { username1 = "read-account-a", username2 = "read-account-b" }, new { username = "fixture", password = "fixture" }),
            InfisicalRotationProfile.MssqlCredentials =>
                ("mssql", new { username1 = "fixture", username2 = "fixture" }, new { username = "fixture", password = "fixture" }),
            InfisicalRotationProfile.MysqlCredentials =>
                ("mysql", new { username1 = "fixture", username2 = "fixture" }, new { username = "fixture", password = "fixture" }),
            InfisicalRotationProfile.OracledbCredentials =>
                ("oracledb", new { username1 = "fixture", username2 = "fixture" }, new { username = "fixture", password = "fixture" }),
            InfisicalRotationProfile.Auth0ClientSecret =>
                ("auth0", new { clientId = "fixture" }, new { clientId = "fixture", clientSecret = "fixture" }),
            InfisicalRotationProfile.AzureClientSecret =>
                ("azure-client-secrets", new { objectId = "fixture", clientId = "fixture" }, new { clientId = "fixture", clientSecret = "fixture" }),
            InfisicalRotationProfile.AwsIamUserSecret =>
                ("aws", new { userName = "fixture" }, new { accessKeyId = "fixture", secretAccessKey = "fixture" }),
            InfisicalRotationProfile.LdapPassword =>
                ("ldap", new { dn = "fixture" }, new { dn = "fixture", password = "fixture" }),
            InfisicalRotationProfile.OktaClientSecret =>
                ("okta", new { clientId = "fixture" }, new { clientId = "fixture", clientSecret = "fixture" }),
            InfisicalRotationProfile.RedisCredentials =>
                ("redis", new { permissionScope = "fixture" }, new { username = "fixture", password = "fixture" }),
            InfisicalRotationProfile.MongodbCredentials =>
                ("mongodb", new { username1 = "fixture", username2 = "fixture" }, new { username = "fixture", password = "fixture" }),
            InfisicalRotationProfile.DatabricksServicePrincipalSecret =>
                ("databricks", new { servicePrincipalId = "fixture", clientId = "fixture" }, new { clientId = "fixture", clientSecret = "fixture" }),
            InfisicalRotationProfile.UnixLinuxLocalAccount =>
                ("ssh", new { username = "fixture" }, new { username = "fixture", password = "fixture" }),
            InfisicalRotationProfile.DbtServiceToken =>
                ("dbt", new { tokenName = "fixture", permissionGrants = new[] { new { permissionSet = "readonly" } } }, new { serviceToken = "fixture" }),
            InfisicalRotationProfile.WindowsLocalAccount =>
                ("smb", new { username = "fixture" }, new { username = "fixture", password = "fixture" }),
            InfisicalRotationProfile.OpenRouterApiKey =>
                ("open-router", new { name = "fixture" }, new { apiKey = "fixture" }),
            InfisicalRotationProfile.LitellmApiKey =>
                ("litellm", new { name = "fixture" }, new { apiKey = "fixture" }),
            InfisicalRotationProfile.OpenaiServiceAccount =>
                ("openai", new { projectId = "fixture", name = "fixture" }, new { apiKey = "fixture" }),
            InfisicalRotationProfile.HpIloLocalAccount =>
                ("ssh", new { username = "fixture" }, new { username = "fixture", password = "fixture" }),
            InfisicalRotationProfile.SupabaseApiKey =>
                ("supabase", new { projectRef = "fixture", keyType = "publishable" }, new { apiKey = "fixture" }),
            InfisicalRotationProfile.SalesforceOauthCredentials =>
                ("salesforce", new { appId = "fixture", appName = "fixture" }, new { consumerKey = "fixture", consumerSecret = "fixture" }),
            InfisicalRotationProfile.DatadogApplicationKeySecret =>
                ("datadog", new { serviceAccountId = "fixture" }, new { applicationKeyId = "fixture", applicationKey = "fixture" }),
            InfisicalRotationProfile.DatadogApiKey =>
                ("datadog", new { name = "fixture" }, new { apiKeyId = "fixture", apiKey = "fixture" }),
            InfisicalRotationProfile.ConvexAccessKey =>
                ("convex", new { namePrefix = "fixture" }, new { accessKey = "fixture" }),
            InfisicalRotationProfile.FireworksApiKey =>
                ("fireworks", new { serviceAccountUserId = "fixture" }, new { apiKey = "fixture" }),
            InfisicalRotationProfile.SnowflakeUserKeyPair =>
                ("snowflake", new { username = "fixture" }, new { privateKey = "fixture", publicKey = "fixture" }),
            InfisicalRotationProfile.CloudflareApiToken =>
                ("cloudflare", new { name = "fixture", policies = new[] { new { effect = "allow", scope = "account", permissionGroupIds = new[] { "fixture" } } } }, new { tokenId = "fixture", apiToken = "fixture" }),
            InfisicalRotationProfile.CloudflareR2AccessKey =>
                ("cloudflare", new { name = "fixture", buckets = new[] { new { name = "fixture" } } }, new { accessKeyId = "fixture", secretAccessKey = "fixture" }),
            InfisicalRotationProfile.StripeApiKey =>
                ("stripe", new { permissions = new[] { "account_link_write" } }, new { apiKey = "fixture" }),
            InfisicalRotationProfile.GcpServiceAccountKey =>
                ("gcp", new { serviceAccountEmail = "account@example.test" }, new { serviceAccountKey = "fixture" }),
            _ => throw new ArgumentOutOfRangeException(nameof(selected))
        };

        private Dictionary<string, object?> Rotation(string id)
        {
            var state = Sample(profile, id, Status, Enabled);
            if (ReplacementField is not null)
            {
                using var replacement = JsonDocument.Parse(Replacement!);
                state[ReplacementField] = replacement.RootElement.Clone();
            }
            return state;
        }

        internal static Dictionary<string, object?> Sample(InfisicalRotationProfile profile, string id, string status, bool enabled)
        {
            var fixture = ProfileFixture(profile);
            return new Dictionary<string, object?>
            {
                ["id"] = id,
                ["projectId"] = "private-project",
                ["type"] = RotationProjection.WireProfile(profile),
                ["environment"] = new { slug = "private-env", id = OtherId, name = "private-env-name" },
                ["folder"] = new { path = "/private-path", id = OtherId },
                ["rotationStatus"] = status,
                ["isAutoRotationEnabled"] = enabled,
                ["isLastRotationManual"] = true,
                ["lastRotationAttemptedAt"] = "2026-10-09T10:00:00Z",
                ["lastRotatedAt"] = "2026-10-08T10:00:00Z",
                ["nextRotationAt"] = null,
                ["lastRotationJobId"] = "job-private",
                ["lastRotationMessage"] = "private-provider-message",
                ["name"] = "private-name",
                ["parameters"] = fixture.Parameters,
                ["secretsMapping"] = fixture.Mapping,
                ["createdAt"] = "2026-10-01T10:00:00Z",
                ["updatedAt"] = "2026-10-09T10:00:00Z",
                ["folderId"] = OtherId,
                ["connectionId"] = OtherId,
                ["connection"] = new { app = fixture.App, name = "private-connection", id = OtherId },
                ["rotateAtUtc"] = new { hours = 10, minutes = 0 },
                ["rotationInterval"] = 1
            };
        }
    }

    private sealed class BodyStream(byte[] bytes, Action disposed) : MemoryStream(bytes)
    {
        public override bool CanSeek => false;
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                disposed();
            }
            base.Dispose(disposing);
        }
    }
}
