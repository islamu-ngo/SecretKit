using System.Text;
using System.Text.Json.Nodes;
using Azure.Core;
using Azure.Core.Pipeline;
using SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management;
using SecretKit.AzureKeyVault.Management;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

public sealed partial class AzureManagementOperationNativeCaptureTests
{
    [Test]
    public async Task StatusPrivateDeleteCancellationCaptureRetainsOriginalDisconnected200AndActualTasks()
    {
        using var f = new Fixture(name: "DeletePrivateConnection", boundary: "cancellation-boundary");
        Task? start = null, canceled = null, later = null;
        await Assert.That(await f.Start(retained: t => start = t)).IsEqualTo(ObservedCall.Accepted);
        var initialState = f.Handle!.State;
        await Assert.That(initialState is NativeProvisioningState.Pending or NativeProvisioningState.Succeeded).IsTrue();
        await Assert.That(f.Receipt.Evidence).IsEqualTo(DispatchEvidence.Pending);
        await Assert.That(f.Source.TryGetStatusPrivateConnectionDeleteCancellationStart(f.Window, f.Binding, f.Client,
            (PrivateConnectionScope)f.Scope, f.Receipt, start!, f.Handle!, out var proof)).IsTrue();
        await Assert.That(proof).IsNotNull();
        await Assert.That(f.Source.TryGetStatusPrivateConnectionDeleteCancellationStart(f.Window, f.Binding with { },
            f.Client, (PrivateConnectionScope)f.Scope, f.Receipt, start!, f.Handle!, out _)).IsFalse();
        await Assert.That(f.Source.TryGetStatusPrivateConnectionDeleteCancellationStart(f.Window, f.Binding,
            f.Client, (PrivateConnectionScope)f.Scope, f.Receipt, Task.CompletedTask, f.Handle!, out _)).IsFalse();
        using var stop = new CancellationTokenSource();
        stop.Cancel();
        await Assert.That(async () => await f.Source.CheckCanceledStatusAsync(f.Window, f.Binding.Selector,
            f.Handle!, stop.Token, t => canceled = t)).Throws<OperationCanceledException>();
        await Assert.That(canceled!.IsCanceled).IsTrue();
        await Assert.That(f.Handle.State).IsEqualTo(initialState);
        await Assert.That(f.Window.Status).IsNull();
        await Assert.That(f.Source.OwnsPrivateConnectionDeleteCanceledStatusAttempt(f.Window, f.Binding, f.Client,
            (PrivateConnectionScope)f.Scope, f.Receipt, start!, f.Handle!, canceled)).IsTrue();
        await Assert.That(f.Source.OwnsPrivateConnectionDeleteCanceledStatusAttempt(f.Window, f.Binding, f.Client,
            (PrivateConnectionScope)f.Scope, f.Receipt, start!, f.Handle!, Task.FromCanceled<ProvisioningCheck>(stop.Token))).IsFalse();
        await Assert.That((await f.Check(retained: t => later = t))?.Value).IsEqualTo(NativeProvisioningState.Succeeded);
        await Assert.That(f.Handle.State).IsEqualTo(NativeProvisioningState.Succeeded);
        await Assert.That(f.Receipt.Evidence).IsEqualTo(DispatchEvidence.Pending);
        await Assert.That(ReferenceEquals(canceled, later)).IsFalse();
        await Assert.That(f.Source.OwnsStatusPrivateConnectionDeleteCancellationCompletion(f.Window, f.Binding, f.Client,
            (PrivateConnectionScope)f.Scope, f.Receipt, start!, f.Handle!, canceled, later!)).IsTrue();
        var foreign = new TaskCompletionSource<ProvisioningCheck>(TaskCreationOptions.RunContinuationsAsynchronously);
        foreign.SetResult(ProvisioningCheck.Success(NativeProvisioningState.Succeeded));
        await Assert.That(ReferenceEquals(foreign.Task, later)).IsFalse();
        await Assert.That(f.Source.OwnsStatusPrivateConnectionDeleteCancellationCompletion(f.Window, f.Binding, f.Client,
            (PrivateConnectionScope)f.Scope, f.Receipt, start!, f.Handle!, canceledTask: canceled, statusTask: foreign.Task)).IsFalse();
        await Assert.That(f.Source.OwnsNativeStatusCompletion(f.Window, f.Binding)).IsFalse();
        await Assert.That(f.Source.TryGetStatusTarget(f.Window, f.Binding, out _)).IsFalse();
        await Assert.That(f.Window.Status!.Attempts.Count).IsEqualTo(0);
        await Assert.That(f.Backend.Requests.Count).IsEqualTo(1);
        await Assert.That(f.Backend.Requests.Single().Method).IsEqualTo("DELETE");
        await Assert.That(f.Backend.RequestBytes.Length).IsEqualTo(0);
        await f.Source.SealAsync(f.Window);
        await Assert.That(f.Window.Start!.Owned.All(b => b.All(v => v == 0))).IsTrue();
        await Assert.That(f.Backend.Disposed).IsFalse();
    }

    [Test]
    [Arguments("pending")]
    [Arguments("updating")]
    [Arguments("201")]
    [Arguments("202")]
    [Arguments("204")]
    [Arguments("denied")]
    [Arguments("empty")]
    [Arguments("missing-endpoint")]
    [Arguments("lost")]
    public async Task StatusPrivateDeleteCancellationCaptureCannotReplaceOriginalWireProof(string fault)
    {
        using var f = new Fixture(name: "DeletePrivateConnection", boundary: "cancellation-boundary");
        if (fault == "pending") f.Backend.StartBody = f.Backend.StartBody.Replace(oldValue: "Disconnected", newValue: "Pending", StringComparison.Ordinal);
        if (fault == "updating") f.Backend.StartBody = f.Backend.StartBody.Replace(oldValue: "Succeeded", newValue: "Updating", StringComparison.Ordinal);
        if (fault == "201") f.Backend.StartStatus = 201;
        if (fault == "202") f.Backend.StartStatus = 202;
        if (fault == "204") f.Backend.StartStatus = 204;
        if (fault == "denied") f.Backend.StartStatus = 403;
        if (fault == "empty") f.Backend.StartBody = "";
        if (fault == "missing-endpoint")
        {
            var body = JsonNode.Parse(f.Backend.StartBody)!;
            body["properties"]!.AsObject().Remove("privateEndpoint");
            f.Backend.StartBody = body.ToJsonString();
        }
        if (fault == "lost") f.Backend.LoseStart = true;
        Task? start = null;
        await f.Start(retained: t => start = t);
        await Assert.That(f.Handle is not null && f.Source.TryGetStatusPrivateConnectionDeleteCancellationStart(f.Window,
            f.Binding, f.Client, (PrivateConnectionScope)f.Scope, f.Receipt, start!, f.Handle, out _)).IsFalse();
        await Assert.That(f.Backend.Requests.Count).IsEqualTo(1);
        await f.Source.SealAsync(f.Window);
    }

    [Test]
    [Arguments("Location")]
    [Arguments("Azure-AsyncOperation")]
    [Arguments("Operation-Location")]
    [Arguments("Retry-After")]
    [Arguments("Content-Encoding")]
    [Arguments("Content-Range")]
    public async Task StatusPrivateDeleteCancellationCaptureRejectsAsyncAndPartialHeaders(string header)
    {
        using var f = new Fixture(name: "DeletePrivateConnection", boundary: "cancellation-boundary");
        f.Backend.ExtraHeaders.Add((header, header == "Retry-After" ? "1" :
            header == "Content-Encoding" ? "gzip" : header == "Content-Range" ? "bytes 0-0/1" :
                Origin + Connection + "?api-version=2026-02-01"));
        Task? start = null;
        await f.Start(retained: t => start = t);
        await Assert.That(f.Handle is not null && f.Source.TryGetStatusPrivateConnectionDeleteCancellationStart(f.Window,
            f.Binding, f.Client, (PrivateConnectionScope)f.Scope, f.Receipt, start!, f.Handle, out _)).IsFalse();
        await Assert.That(f.Backend.Requests.Count).IsEqualTo(1);
        await f.Source.SealAsync(f.Window);
    }

    [Test]
    [Arguments("response")]
    [Arguments("stream")]
    [Arguments("null-stream")]
    public async Task StatusPrivateDeleteCancellationCaptureRejectsPhysicalParserSubstitution(string change)
    {
        PrivateDeleteCancellationSubstitution? substitution = null;
        using var f = new Fixture(name: "DeletePrivateConnection", boundary: "cancellation-boundary",
            decorate: inner => substitution = new(inner, change));
        substitution!.Bytes = Encoding.UTF8.GetBytes(f.Backend.StartBody);
        Task? start = null;
        await f.Start(retained: t => start = t);
        await Assert.That(f.Handle is not null && f.Source.TryGetStatusPrivateConnectionDeleteCancellationStart(f.Window,
            f.Binding, f.Client, (PrivateConnectionScope)f.Scope, f.Receipt, start!, f.Handle, out _)).IsFalse();
        await Assert.That(substitution.Replacements).IsEqualTo(1);
        await f.Source.SealAsync(f.Window);
    }

    [Test]
    [Arguments("uncanceled")]
    [Arguments("foreign-handle")]
    [Arguments("retention")]
    public async Task StatusPrivateDeleteCancellationCaptureRejectsInvalidFirstCheck(string fault)
    {
        using var f = new Fixture(name: "DeletePrivateConnection", boundary: "cancellation-boundary");
        using var other = new Fixture("DeletePrivateConnection");
        Task? start = null, canceled = null;
        await f.Start(retained: t => start = t);
        await other.Start();
        using var stop = new CancellationTokenSource();
        stop.Cancel();
        Task<ProvisioningCheck> Invoke() => f.Source.CheckCanceledStatusAsync(f.Window, f.Binding.Selector,
            fault == "foreign-handle" ? other.Handle! : f.Handle!, fault == "uncanceled" ? default : stop.Token, t =>
            {
                canceled = t;
                if (fault == "retention") throw new InvalidOperationException("controlled-retention-failure");
            });
        if (fault == "retention")
        {
            await Assert.That(async () => await Invoke()).Throws<OperationCanceledException>();
            await Assert.That(canceled!.IsCanceled).IsTrue();
            await Assert.That(f.Source.OwnsPrivateConnectionDeleteCanceledStatusAttempt(f.Window, f.Binding, f.Client,
                (PrivateConnectionScope)f.Scope, f.Receipt, start!, f.Handle!, canceled)).IsFalse();
        }
        else
        {
            await Assert.That(async () => await Invoke()).Throws<InvalidOperationException>();
            await Assert.That(canceled is null).IsTrue();
        }
        await Assert.That(f.Window.Status).IsNull();
        await Assert.That(f.Backend.Requests.Count).IsEqualTo(1);
        await f.Source.SealAsync(f.Window);
        await other.Source.SealAsync(other.Window);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task StatusPrivateDeleteCancellationCaptureMissingAndRepeatedCancelCannotStealLaterSlot(bool repeated)
    {
        using var f = new Fixture(name: "DeletePrivateConnection", boundary: "cancellation-boundary");
        await f.Start();
        using var stop = new CancellationTokenSource();
        stop.Cancel();
        if (repeated)
            await Assert.That(async () => await f.Source.CheckCanceledStatusAsync(f.Window, f.Binding.Selector,
                f.Handle!, stop.Token)).Throws<OperationCanceledException>();
        else await Assert.That(async () => await f.Check()).Throws<InvalidOperationException>();
        await Assert.That(async () => await f.Source.CheckCanceledStatusAsync(f.Window, f.Binding.Selector,
            f.Handle!, stop.Token)).Throws<InvalidOperationException>();
        await Assert.That(async () => await f.Check()).Throws<InvalidOperationException>();
        await Assert.That(f.Backend.Requests.Count).IsEqualTo(1);
        await f.Source.SealAsync(f.Window);
    }

    [Test]
    public async Task StatusPrivateDeleteCancellationCaptureSealIgnoresForgedDiagnosticDrain()
    {
        using var f = new Fixture(name: "DeletePrivateConnection", boundary: "cancellation-boundary");
        f.Credential.Block = true;
        using var cancellation = new CancellationTokenSource();
        Task? sealing = null;
        var work = f.Start(cancellation.Token);
        try
        {
            await f.Credential.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
            sealing = f.Source.SealAsync(f.Window);
            cancellation.Cancel();
            await f.Credential.CancellationObserved.Task.WaitAsync(TimeSpan.FromSeconds(10));
            f.Window.Start!.Drained.TrySetResult();
            f.Window.Start.SdkTask = Task.CompletedTask;
            await Assert.That(sealing.IsCompleted).IsFalse();
            await Assert.That(f.Backend.Requests.Count).IsEqualTo(0);
        }
        finally { f.Credential.Release.TrySetResult(); }
        await Assert.That(async () => await work.WaitAsync(TimeSpan.FromSeconds(10))).Throws<OperationCanceledException>();
        await sealing!.WaitAsync(TimeSpan.FromSeconds(10));
    }

    private sealed class PrivateDeleteCancellationSubstitution(HttpPipelineTransport inner, string change) : HttpPipelineTransport
    {
        internal byte[] Bytes = [];
        internal int Replacements;
        public override Request CreateRequest() => inner.CreateRequest();
        public override void Process(HttpMessage message) => throw new InvalidOperationException("async-only");
        public override async ValueTask ProcessAsync(HttpMessage message)
        {
            await inner.ProcessAsync(message);
            Replacements++;
            if (change == "response") message.Response = new OwnedArmResponse(message.Response.Status,
                reason: message.Response.ReasonPhrase, message.Response.ClientRequestId, message.Response.Headers.ToArray(),
                new MemoryStream(Bytes, writable: false));
            else message.Response.ContentStream = change == "stream" ? new MemoryStream(Bytes, writable: false) : null;
        }
    }
}
