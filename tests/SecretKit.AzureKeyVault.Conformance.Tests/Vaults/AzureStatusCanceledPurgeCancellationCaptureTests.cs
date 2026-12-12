using SecretKit.AzureKeyVault.Management;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

public sealed partial class AzureManagementOperationNativeCaptureTests
{
    [Test]
    [Arguments("selected-contract")]
    [Arguments("independent-effect")]
    [Arguments("cancellation-boundary")]
    public async Task StatusCanceledPurgeCancellationCannotBorrowActualFailedAuthority(string boundary)
    {
        using var f = new Fixture(name: "PurgeDeletedVault", variant: "status.Failed", boundary: boundary,
            statusFailedPurge: boundary == "selected-contract",
            statusFailedPurgeIndependent: boundary == "independent-effect",
            statusFailedPurgeCancellation: boundary == "cancellation-boundary");
        f.Backend.StatusBody = "{\"status\":\"Failed\"}";
        Task? start = null, selected = null;
        await f.Start(retained: task => start = task);
        Task? canceled = boundary == "cancellation-boundary" ? await ActualFailedCancellation(f) : null;
        await f.Check(retained: task => selected = task);
        await Assert.That(f.Source.TryGetStatusCanceledPurgeCancellationStart(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, out _)).IsFalse();
        await Assert.That(f.Source.TryGetStatusCanceledPurgeCancellationTerminalCancellation(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, canceled ?? selected!, selected!, out _)).IsFalse();
        bool owned = boundary switch
        {
            "selected-contract" => f.Source.TryGetStatusFailedPurgeTerminalFailure(f.Window, f.Binding, f.Client,
                (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, selected!, out _),
            "independent-effect" => f.Source.TryGetStatusFailedPurgeIndependentTerminalFailure(f.Window, f.Binding, f.Client,
                (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, selected!, out _),
            _ => f.Source.TryGetStatusFailedPurgeCancellationTerminalFailure(f.Window, f.Binding, f.Client,
                (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, canceled!, selected!, out _)
        };
        await Assert.That(owned).IsTrue();
        await f.Source.SealAsync(f.Window);
    }

    private static async Task<Task> ActualCanceledCancellation(Fixture f)
    {
        using var operand = new CancellationTokenSource();
        operand.Cancel();
        Task? native = null;
        OperationCanceledException? actual = null;
        int requests = f.Backend.Requests.Count;
        try
        {
            await f.Source.CheckStatusCanceledPurgeCancellationCanceledAsync(f.Window, f.Binding.Selector,
                f.Handle!, operand.Token, task => native = task);
        }
        catch (OperationCanceledException exception) { actual = exception; }
        await Assert.That(actual is not null && actual.CancellationToken == operand.Token).IsTrue();
        await Assert.That(native is { IsCanceled: true }).IsTrue();
        await Assert.That(f.Backend.Requests.Count).IsEqualTo(requests);
        await Assert.That(f.Handle!.State).IsEqualTo(NativeProvisioningState.Pending);
        await Assert.That(f.Receipt.Evidence).IsEqualTo(DispatchEvidence.Pending);
        return native!;
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task StatusCanceledPurgeCancellationRequiresCanceledOperandBeforeNormalCall(bool uncanceledOperand)
    {
        using var f = new Fixture(name: "PurgeDeletedVault", variant: "status.Canceled", boundary: "cancellation-boundary",
            statusCanceledPurgeCancellation: true);
        await f.Start();
        int before = f.Backend.Requests.Count;
        Task? leaked = null;
        await Assert.That(async () =>
        {
            if (uncanceledOperand)
                await f.Source.CheckStatusCanceledPurgeCancellationCanceledAsync(f.Window, f.Binding.Selector,
                    f.Handle!, default, task => leaked = task);
            else
                await f.Source.CheckStatusCanceledPurgeCancellationAsync(f.Window, f.Binding.Selector,
                    f.Handle!, default, task => leaked = task);
        }).Throws<InvalidOperationException>();
        await Assert.That(leaked is null).IsTrue();
        await Assert.That(f.Backend.Requests.Count).IsEqualTo(before);
        await f.Source.SealAsync(f.Window);
    }

    [Test]
    public async Task StatusCanceledPurgeCancellationHookOceCannotBecomeActualCanceledWitness()
    {
        using var f = new Fixture(name: "PurgeDeletedVault", variant: "status.Canceled", boundary: "cancellation-boundary",
            statusCanceledPurgeCancellation: true);
        Task? start = null, native = null;
        await f.Start(retained: task => start = task);
        using var operand = new CancellationTokenSource();
        operand.Cancel();
        await Assert.That(async () => await f.Source.CheckStatusCanceledPurgeCancellationCanceledAsync(f.Window,
            f.Binding.Selector, f.Handle!, operand.Token, task =>
            {
                native = task;
                throw new OperationCanceledException();
            })).Throws<OperationCanceledException>();
        await Assert.That(native is { IsCanceled: true }).IsTrue();
        await Assert.That(f.Source.TryGetStatusCanceledPurgeCancellationCanceled(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, native!, out _)).IsFalse();
        await Assert.That(async () => await f.Check()).Throws<InvalidOperationException>();
        await Assert.That(f.Backend.Requests.Count(r => r.Method == "GET")).IsEqualTo(0);
        await f.Source.SealAsync(f.Window);
    }

    [Test]
    [Arguments("selected-contract")]
    [Arguments("independent-effect")]
    public async Task StatusCanceledPurgeCancellationCannotBorrowOtherCanceledTaskAuthority(string boundary)
    {
        using var f = new Fixture(name: "PurgeDeletedVault", variant: "status.Canceled", boundary: boundary,
            statusCanceledPurge: boundary == "selected-contract",
            statusCanceledPurgeIndependent: boundary == "independent-effect");
        f.Backend.StatusBody = "{\"status\":\"Canceled\"}";
        Task? start = null, selected = null;
        await f.Start(retained: task => start = task);
        await f.Check(retained: task => selected = task);
        await Assert.That(f.Source.TryGetStatusCanceledPurgeCancellationStart(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, out _)).IsFalse();
        await Assert.That(f.Source.TryGetStatusCanceledPurgeCancellationTerminalCancellation(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, selected!, selected!, out _)).IsFalse();
        bool owned = boundary == "selected-contract"
            ? f.Source.TryGetStatusCanceledPurgeTerminalCancellation(f.Window, f.Binding, f.Client,
                (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, selected!, out _)
            : f.Source.TryGetStatusCanceledPurgeIndependentTerminalCancellation(f.Window, f.Binding, f.Client,
                (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, selected!, out _);
        await Assert.That(owned).IsTrue();
        await f.Source.SealAsync(f.Window);
    }

    [Test]
    public async Task StatusCanceledPurgeCancellationDoesNotBlockGenericNonPurgeNativeFacts()
    {
        using var f = new Fixture(name: "CreateOrUpdateVault", variant: "status.Canceled", boundary: "cancellation-boundary");
        f.AsyncStart();
        f.Backend.StartStatus = 201;
        f.Backend.StartBody = f.Backend.FinalBody!.Replace(oldValue: "Succeeded", newValue: "Updating", StringComparison.Ordinal);
        f.Backend.StatusBody = "{\"status\":\"Succeeded\"}";
        await Assert.That(await f.Start()).IsEqualTo(ObservedCall.Accepted);
        await Assert.That((await f.Check())?.Value).IsEqualTo(NativeProvisioningState.Succeeded);
        await Assert.That(f.Handle!.State).IsEqualTo(NativeProvisioningState.Succeeded);
        await Assert.That(f.Source.OwnsNativeStatusCompletion(f.Window, f.Binding)).IsTrue();
        await f.Source.SealAsync(f.Window);
    }

    [Test]
    public async Task StatusCanceledPurgeCancellationProofRequiresActualTerminalCancellationTaskNotCachedUnknown()
    {
        using var f = new Fixture(name: "PurgeDeletedVault", variant: "status.Canceled", boundary: "cancellation-boundary", statusCanceledPurgeCancellation: true);
        f.Backend.StatusBody = "{\"status\":\"Canceled\"}";
        Task? start = null, selected = null;
        await Assert.That(await f.Start(retained: task => start = task)).IsEqualTo(ObservedCall.Accepted);
        Task canceled = await ActualCanceledCancellation(f);
        await Assert.That(f.Source.TryGetStatusCanceledPurgeCancellationStart(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, out var issued)).IsTrue();
        await Assert.That(f.Source.TryGetStatusCanceledPurgeStart(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, out _)).IsFalse();
        await Assert.That(f.Source.TryGetStatusFailedPurgeCancellationStart(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, out _)).IsFalse();
        await Assert.That(f.Source.TryGetStatusCanceledPurgeCancellationCanceled(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, canceled, out var rejection)).IsTrue();
        using var other = new CancellationTokenSource();
        other.Cancel();
        Task copiedCanceled = Task.FromCanceled<ProvisioningCheck>(other.Token);
        await Assert.That(f.Source.TryGetStatusCanceledPurgeCancellationCanceled(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, copiedCanceled, out _)).IsFalse();
        await Assert.That((await f.Check(retained: task => selected = task))?.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(f.Source.TryGetStatusCanceledPurgeCancellationTerminalCancellation(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, canceled, selected!, out var failure)).IsTrue();
        await Assert.That(ReferenceEquals(failure!.Start, issued)).IsTrue();
        await Assert.That(ReferenceEquals(failure.Canceled, rejection)).IsTrue();
        await Assert.That(f.Source.TryGetStatusCanceledPurgeCancellationTerminalCancellation(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, copiedCanceled, selected!, out _)).IsFalse();
        await Assert.That(failure.Outcome).IsEqualTo(ObservedCall.Rejected(SecretErrorCategory.Unknown));
        await Assert.That(failure.State).IsEqualTo(NativeProvisioningState.Canceled);
        await Assert.That(failure.ReceiptEvidence).IsEqualTo(DispatchEvidence.Pending);
        var fabricated = new TaskCompletionSource<ProvisioningCheck>(TaskCreationOptions.RunContinuationsAsynchronously);
        fabricated.SetResult(ProvisioningCheck.Failure(new SecretError(SecretErrorCode.Unknown)));
        await Assert.That(f.Source.TryGetStatusCanceledPurgeCancellationTerminalCancellation(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, canceledTask: canceled, checkTask: fabricated.Task, out _)).IsFalse();
        await Assert.That((await f.Handle!.CheckStatusAsync())?.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(f.Source.OwnsStatusCanceledPurgeCancellationTerminalCancellation(failure, f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle, canceled, selected!)).IsTrue();
        await Assert.That(f.Source.OwnsNativeStatusCompletion(f.Window, f.Binding)).IsFalse();
        await Assert.That(f.Backend.Requests.Count(r => r.Method == "POST")).IsEqualTo(1);
        await Assert.That(f.Backend.Requests.Count(r => r.Method == "GET")).IsEqualTo(1);
        await f.Source.SealAsync(f.Window);
    }

    [Test]
    [Arguments("InProgress")]
    [Arguments("Succeeded")]
    [Arguments("Failed")]
    [Arguments("future-state")]
    [Arguments("malformed")]
    [Arguments("denied")]
    [Arguments("lost")]
    public async Task StatusCanceledPurgeCancellationOtherOrUnavailableNativeResultCannotMintTerminalCancellation(string state)
    {
        using var f = new Fixture(name: "PurgeDeletedVault", variant: "status.Canceled", boundary: "cancellation-boundary", statusCanceledPurgeCancellation: true);
        Task? start = null, selected = null;
        await f.Start(retained: task => start = task);
        Task canceled = await ActualCanceledCancellation(f);
        f.Backend.StatusBody = state == "malformed" ? "{" : "{\"status\":\"" + state + "\"}";
        if (state == "denied") f.Backend.StatusStatus = 403;
        if (state == "lost") f.Backend.LoseStatus = true;
        try { await f.Check(retained: task => selected = task); }
        catch (InvalidOperationException) { }
        await Assert.That(f.Source.TryGetStatusCanceledPurgeCancellationTerminalCancellation(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, canceled, selected!, out _)).IsFalse();
        await f.Source.SealAsync(f.Window);
    }

    [Test]
    [Arguments("selected-contract")]
    [Arguments("independent-effect")]
    [Arguments("cancellation-boundary")]
    public async Task StatusCanceledPurgeCancellationCannotBorrowPendingStartAuthority(string boundary)
    {
        using var f = new Fixture(name: "PurgeDeletedVault", variant: "status.Pending", boundary: boundary,
            statusPendingPurge: boundary == "selected-contract",
            statusPendingPurgeIndependent: boundary == "independent-effect",
            statusPendingPurgeCancellation: boundary == "cancellation-boundary");
        Task? start = null;
        await f.Start(retained: task => start = task);
        await Assert.That(f.Source.TryGetStatusCanceledPurgeCancellationStart(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, out _)).IsFalse();
        await f.Source.SealAsync(f.Window);
    }

    [Test]
    public async Task StatusCanceledPurgeCancellationRegistrationCannotAuthorizePendingOrGenericCompletion()
    {
        using var f = new Fixture(name: "PurgeDeletedVault", variant: "status.Canceled", boundary: "cancellation-boundary", statusCanceledPurgeCancellation: true);
        Task? start = null;
        await f.Start(retained: task => start = task);
        await Assert.That(f.Source.TryGetStatusPendingPurgeStart(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, out _)).IsFalse();
        await Assert.That(f.Source.TryGetStatusPendingPurgeIndependentStart(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, out _)).IsFalse();
        await Assert.That(f.Source.TryGetStatusPendingPurgeCancellationStart(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, out _)).IsFalse();
        await Assert.That(async () => await f.Source.CheckStatusAsync(f.Window, f.Binding.Selector, f.Handle!))
            .Throws<InvalidOperationException>();
        await f.Source.SealAsync(f.Window);
    }

}
