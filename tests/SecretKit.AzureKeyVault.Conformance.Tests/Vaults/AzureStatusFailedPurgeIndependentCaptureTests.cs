using SecretKit.AzureKeyVault.Management;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

public sealed partial class AzureManagementOperationNativeCaptureTests
{
    [Test]
    public async Task StatusFailedPurgeIndependentCannotBorrowSelectedFailureAuthority()
    {
        using var f = new Fixture(name: "PurgeDeletedVault", variant: "status.Failed", statusFailedPurge: true);
        f.Backend.StatusBody = "{\"status\":\"Failed\"}";
        Task? start = null, selected = null;
        await f.Start(retained: task => start = task);
        await f.Check(retained: task => selected = task);
        await Assert.That(f.Source.TryGetStatusFailedPurgeIndependentStart(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, out _)).IsFalse();
        await Assert.That(f.Source.TryGetStatusFailedPurgeIndependentTerminalFailure(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, selected!, out _)).IsFalse();
        await Assert.That(f.Source.TryGetStatusFailedPurgeTerminalFailure(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, selected!, out _)).IsTrue();
        await f.Source.SealAsync(f.Window);
    }

    [Test]
    public async Task StatusFailedPurgeIndependentProofRequiresActualTerminalFailureTaskNotCachedUnknown()
    {
        using var f = new Fixture(name: "PurgeDeletedVault", variant: "status.Failed", boundary: "independent-effect", statusFailedPurgeIndependent: true);
        f.Backend.StatusBody = "{\"status\":\"Failed\"}";
        Task? start = null, selected = null;
        await Assert.That(await f.Start(retained: task => start = task)).IsEqualTo(ObservedCall.Accepted);
        await Assert.That(f.Source.TryGetStatusFailedPurgeIndependentStart(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, out var issued)).IsTrue();
        await Assert.That(f.Source.TryGetStatusFailedPurgeStart(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, out _)).IsFalse();
        await Assert.That((await f.Check(retained: task => selected = task))?.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(f.Source.TryGetStatusFailedPurgeIndependentTerminalFailure(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, selected!, out var failure)).IsTrue();
        await Assert.That(ReferenceEquals(failure!.Start, issued)).IsTrue();
        await Assert.That(failure.Outcome).IsEqualTo(ObservedCall.Rejected(SecretErrorCategory.Unknown));
        await Assert.That(failure.State).IsEqualTo(NativeProvisioningState.Failed);
        await Assert.That(failure.ReceiptEvidence).IsEqualTo(DispatchEvidence.Pending);
        var fabricated = new TaskCompletionSource<ProvisioningCheck>(TaskCreationOptions.RunContinuationsAsynchronously);
        fabricated.SetResult(ProvisioningCheck.Failure(new SecretError(SecretErrorCode.Unknown)));
        await Assert.That(f.Source.TryGetStatusFailedPurgeIndependentTerminalFailure(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, fabricated.Task, out _)).IsFalse();
        await Assert.That((await f.Handle!.CheckStatusAsync())?.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(f.Source.OwnsStatusFailedPurgeIndependentTerminalFailure(failure, f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle, selected!)).IsTrue();
        await Assert.That(f.Source.OwnsNativeStatusCompletion(f.Window, f.Binding)).IsFalse();
        await Assert.That(f.Backend.Requests.Count(r => r.Method == "POST")).IsEqualTo(1);
        await Assert.That(f.Backend.Requests.Count(r => r.Method == "GET")).IsEqualTo(1);
        await f.Source.SealAsync(f.Window);
    }

    [Test]
    [Arguments("InProgress")]
    [Arguments("Succeeded")]
    [Arguments("Canceled")]
    [Arguments("future-state")]
    [Arguments("malformed")]
    [Arguments("denied")]
    [Arguments("lost")]
    public async Task StatusFailedPurgeIndependentOtherOrUnavailableNativeResultCannotMintFailure(string state)
    {
        using var f = new Fixture(name: "PurgeDeletedVault", variant: "status.Failed", boundary: "independent-effect", statusFailedPurgeIndependent: true);
        Task? start = null, selected = null;
        await f.Start(retained: task => start = task);
        f.Backend.StatusBody = state == "malformed" ? "{" : "{\"status\":\"" + state + "\"}";
        if (state == "denied") f.Backend.StatusStatus = 403;
        if (state == "lost") f.Backend.LoseStatus = true;
        try { await f.Check(retained: task => selected = task); }
        catch (InvalidOperationException) { }
        await Assert.That(f.Source.TryGetStatusFailedPurgeIndependentTerminalFailure(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, selected!, out _)).IsFalse();
        await f.Source.SealAsync(f.Window);
    }

    [Test]
    [Arguments("selected-contract")]
    [Arguments("independent-effect")]
    [Arguments("cancellation-boundary")]
    public async Task StatusFailedPurgeIndependentCannotBorrowPendingStartAuthority(string boundary)
    {
        using var f = new Fixture(name: "PurgeDeletedVault", variant: "status.Pending", boundary: boundary,
            statusPendingPurge: boundary == "selected-contract",
            statusPendingPurgeIndependent: boundary == "independent-effect",
            statusPendingPurgeCancellation: boundary == "cancellation-boundary");
        Task? start = null;
        await f.Start(retained: task => start = task);
        await Assert.That(f.Source.TryGetStatusFailedPurgeIndependentStart(f.Window, f.Binding, f.Client,
            (DeletedVaultScope)f.Scope, f.Receipt, start!, f.Handle!, out _)).IsFalse();
        await f.Source.SealAsync(f.Window);
    }

    [Test]
    public async Task StatusFailedPurgeIndependentRegistrationCannotAuthorizePendingOrGenericCompletion()
    {
        using var f = new Fixture(name: "PurgeDeletedVault", variant: "status.Failed", boundary: "independent-effect", statusFailedPurgeIndependent: true);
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
