using System.Text.Json.Nodes;
using SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management;
using SecretKit.AzureKeyVault.Management;
using R = SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management.ManagementOperationResourceCollector;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

public sealed partial class AzureManagementOperationResourceCollectorTests
{
    [Test]
    [Arguments("selected-contract")]
    [Arguments("independent-effect")]
    [Arguments("cancellation-boundary")]
    public async Task StatusCanceledPurgeCancellationCannotBorrowActualFailedResourceAuthority(string boundary)
    {
        using var f = new Fixture(operation: "PurgeDeletedVault", variant: "status.Failed", boundary);
        var binding = ConfigureFailedPurgeResource(f, "SelectedDeletedPresent");
        var baseline = FailedPurgeResourceBaseline();
        var window = boundary switch
        {
            "selected-contract" => f.Collector.ArmStatusFailedPurge(binding, baseline,
                R.StatusFailedPurgeReadPhase.SelectedDeletedPresent),
            "independent-effect" => f.Collector.ArmStatusFailedPurgeIndependent(binding, baseline,
                R.StatusFailedPurgeIndependentReadPhase.SelectedDeletedPresent),
            _ => f.Collector.ArmStatusFailedPurgeCancellation(binding, baseline,
                R.StatusFailedPurgeCancellationReadPhase.SelectedDeletedPresent)
        };
        var task = f.Collector.CollectAsync(window, binding).AsTask();
        using var measured = await task;
        await Assert.That(f.Collector.TryGetStatusCanceledPurgeCancellationRead(window, binding,
            R.StatusCanceledPurgeCancellationReadPhase.SelectedDeletedPresent, task, out _)).IsFalse();
        bool owned = boundary switch
        {
            "selected-contract" => f.Collector.TryGetStatusFailedPurgeRead(window, binding,
                R.StatusFailedPurgeReadPhase.SelectedDeletedPresent, task, out _),
            "independent-effect" => f.Collector.TryGetStatusFailedPurgeIndependentRead(window, binding,
                R.StatusFailedPurgeIndependentReadPhase.SelectedDeletedPresent, task, out _),
            _ => f.Collector.TryGetStatusFailedPurgeCancellationRead(window, binding,
                R.StatusFailedPurgeCancellationReadPhase.SelectedDeletedPresent, task, out _)
        };
        await Assert.That(owned).IsTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task StatusCanceledPurgeCancellationCannotBorrowSelectedResourceAuthority(bool independent)
    {
        using var f = new Fixture(operation: "PurgeDeletedVault", variant: "status.Canceled",
            boundary: independent ? "independent-effect" : "selected-contract");
        var binding = ConfigureCanceledPurgeResource(f, "SelectedDeletedPresent");
        var window = independent
            ? f.Collector.ArmStatusCanceledPurgeIndependent(binding, CanceledPurgeResourceBaseline(),
                R.StatusCanceledPurgeIndependentReadPhase.SelectedDeletedPresent)
            : f.Collector.ArmStatusCanceledPurge(binding, CanceledPurgeResourceBaseline(),
                R.StatusCanceledPurgeReadPhase.SelectedDeletedPresent);
        var task = f.Collector.CollectAsync(window, binding).AsTask();
        using var measured = await task;
        await Assert.That(f.Collector.TryGetStatusCanceledPurgeCancellationRead(window, binding,
            R.StatusCanceledPurgeCancellationReadPhase.SelectedDeletedPresent, task, out _)).IsFalse();
        bool owned = independent
            ? f.Collector.TryGetStatusCanceledPurgeIndependentRead(window, binding,
                R.StatusCanceledPurgeIndependentReadPhase.SelectedDeletedPresent, task, out _)
            : f.Collector.TryGetStatusCanceledPurgeRead(window, binding,
                R.StatusCanceledPurgeReadPhase.SelectedDeletedPresent, task, out _);
        await Assert.That(owned).IsTrue();
    }

    [Test]
    [Arguments("ReadyActiveAbsent")]
    [Arguments("ReadyDeletedPresent")]
    [Arguments("BaselineActiveAbsent")]
    [Arguments("BaselineDeletedPresent")]
    [Arguments("SelectedActiveAbsent")]
    [Arguments("SelectedDeletedPresent")]
    [Arguments("CleanupActiveAbsent")]
    [Arguments("CleanupDeletedPresent")]
    [Arguments("FinalActiveAbsent")]
    [Arguments("FinalDeletedAbsent")]
    public async Task StatusCanceledPurgeCancellationResourceProofRequiresExactPhaseAndActualNativeTask(string phaseName)
    {
        using var f = new Fixture(operation: "PurgeDeletedVault", variant: "status.Canceled", boundary: "cancellation-boundary");
        var phase = Enum.Parse<R.StatusCanceledPurgeCancellationReadPhase>(phaseName);
        var binding = ConfigureCanceledPurgeCancellationResource(f, phaseName);
        var window = f.Collector.ArmStatusCanceledPurgeCancellation(binding, CanceledPurgeCancellationResourceBaseline(), phase);
        var task = f.Collector.CollectAsync(window, binding).AsTask();
        using var measured = await task;
        await Assert.That(f.Collector.TryGetStatusCanceledPurgeCancellationRead(window, binding, phase, task, out var proof)).IsTrue();
        await Assert.That(f.Collector.OwnsStatusCanceledPurgeCancellationRead(proof!, window, binding, phase, task)).IsTrue();
        var forged = new TaskCompletionSource<R.Measurement>(TaskCreationOptions.RunContinuationsAsynchronously);
        forged.SetResult(measured);
        await Assert.That(f.Collector.TryGetStatusCanceledPurgeCancellationRead(window, binding, phase, forged.Task, out _)).IsFalse();
        await Assert.That(f.Collector.TryGetStatusCanceledPurgeCancellationRead(window, binding with { }, phase, task, out _)).IsFalse();
        var foreign = phase == R.StatusCanceledPurgeCancellationReadPhase.ReadyActiveAbsent
            ? R.StatusCanceledPurgeCancellationReadPhase.FinalActiveAbsent : R.StatusCanceledPurgeCancellationReadPhase.ReadyActiveAbsent;
        await Assert.That(f.Collector.TryGetStatusCanceledPurgeCancellationRead(window, binding, foreign, task, out _)).IsFalse();
        await Assert.That(f.Backend.Requests.Count).IsEqualTo(1);
    }

    [Test]
    [Arguments("ReadyActiveAbsent", "")]
    [Arguments("FinalDeletedAbsent", "")]
    [Arguments("ReadyActiveAbsent", "{ ")]
    [Arguments("FinalDeletedAbsent", "{ ")]
    [Arguments("ReadyActiveAbsent", "Forbidden")]
    [Arguments("FinalDeletedAbsent", "VaultNotFound")]
    [Arguments("FinalDeletedAbsent", "DeletedVaultNotFound")]
    public async Task StatusCanceledPurgeCancellationResourceAbsenceRequiresStrictNativeResourceNotFound(string phaseName, string code)
    {
        using var f = new Fixture(operation: "PurgeDeletedVault", variant: "status.Canceled", boundary: "cancellation-boundary");
        var phase = Enum.Parse<R.StatusCanceledPurgeCancellationReadPhase>(phaseName);
        var binding = ConfigureCanceledPurgeCancellationResource(f, phaseName);
        f.Body = code.Length == 0 || code.StartsWith('{') ? code : new JsonObject
        { ["error"] = new JsonObject { ["code"] = code } }.ToJsonString();
        var window = f.Collector.ArmStatusCanceledPurgeCancellation(binding, CanceledPurgeCancellationResourceBaseline(), phase);
        var task = f.Collector.CollectAsync(window, binding).AsTask();
        using var measured = await task;
        await Assert.That(f.Collector.TryGetStatusCanceledPurgeCancellationRead(window, binding, phase, task, out _)).IsFalse();
        await Assert.That(f.Backend.Requests.Count).IsEqualTo(1);
    }

    [Test]
    [Arguments("id")]
    [Arguments("vaultId")]
    [Arguments("location")]
    [Arguments("tags")]
    [Arguments("purgeProtectionEnabled")]
    [Arguments("deletionDate")]
    public async Task StatusCanceledPurgeCancellationDeletedReadRequiresCompleteOwnedNativeMetadata(string field)
    {
        using var f = new Fixture(operation: "PurgeDeletedVault", variant: "status.Canceled", boundary: "cancellation-boundary");
        var binding = ConfigureCanceledPurgeCancellationResource(f, "SelectedDeletedPresent");
        var body = JsonNode.Parse(f.Body)!;
        if (field == "id") body["id"] = f.Path + "-foreign";
        else body["properties"]!.AsObject().Remove(field);
        f.Body = body.ToJsonString();
        var phase = R.StatusCanceledPurgeCancellationReadPhase.SelectedDeletedPresent;
        var window = f.Collector.ArmStatusCanceledPurgeCancellation(binding, CanceledPurgeCancellationResourceBaseline(), phase);
        var task = f.Collector.CollectAsync(window, binding).AsTask();
        using var measured = await task;
        await Assert.That(f.Collector.TryGetStatusCanceledPurgeCancellationRead(window, binding, phase, task, out _)).IsFalse();
        await Assert.That(f.Backend.Requests.Count).IsEqualTo(1);
    }

    private static VaultAdministrationEffects.Configuration CanceledPurgeCancellationResourceBaseline() =>
        new("eastus", Guid.Parse(Tenant), VaultSku.Standard, Rbac: true, PurgeProtection: false, 7, PublicNetworkAccess: true, []);

    private static ManagementOperationNativeCapture.Binding ConfigureCanceledPurgeCancellationResource(Fixture f, string phase)
    {
        string name = "skv" + f.Binding.Selector.Nonce.ToString("N")[..21];
        var vault = new VaultScope(new(new(Guid.Parse(Subscription)), "resource-group"), name);
        ManagementScope scope = phase.Contains("Active", StringComparison.Ordinal)
            ? vault : new DeletedVaultScope(vault.ResourceGroup.Subscription, location: "eastus", vaultName: name);
        var binding = f.Binding with { Resource = scope };
        f.Path = scope is VaultScope ? vault.ExportResourceId() :
            "/subscriptions/" + Subscription + "/providers/Microsoft.KeyVault/locations/eastus/deletedVaults/" + name;
        if (phase.EndsWith("Absent", StringComparison.Ordinal))
        {
            f.Status = 404;
            f.Body = "{\"error\":{\"code\":\"ResourceNotFound\"}}";
            return binding;
        }
        var body = JsonNode.Parse(f.Body)!;
        body["id"] = f.Path;
        body["name"] = name;
        body["type"] = "Microsoft.KeyVault/deletedVaults";
        body["properties"]!["vaultId"] = vault.ExportResourceId();
        body["properties"]!["tags"] = new JsonObject { ["secretkit-fixture"] = f.Binding.Selector.Nonce.ToString("N") };
        f.Body = body.ToJsonString();
        return binding;
    }


    [Test]
    public async Task StatusCanceledPurgeCancellationResourceRequiresExplicitRegistrationNotGenericRead()
    {
        using var f = new Fixture(operation: "PurgeDeletedVault", variant: "status.Canceled", boundary: "cancellation-boundary");
        var binding = ConfigureCanceledPurgeCancellationResource(f, "SelectedDeletedPresent");
        await Assert.That(() => f.Collector.Arm(binding)).Throws<ArgumentException>();
        await Assert.That(f.Backend.Requests.Count).IsEqualTo(0);
        var window = f.Collector.ArmStatusCanceledPurgeCancellation(binding, CanceledPurgeCancellationResourceBaseline(),
            R.StatusCanceledPurgeCancellationReadPhase.SelectedDeletedPresent);
        var task = f.Collector.CollectAsync(window, binding).AsTask();
        using var measured = await task;
        await Assert.That(f.Collector.TryGetStatusCanceledPurgeCancellationRead(window, binding,
            R.StatusCanceledPurgeCancellationReadPhase.SelectedDeletedPresent, task, out var proof)).IsTrue();
        await Assert.That(f.Collector.OwnsStatusCanceledPurgeCancellationRead(proof!, window, binding,
            R.StatusCanceledPurgeCancellationReadPhase.SelectedDeletedPresent, task)).IsTrue();
        await Assert.That(f.Collector.TryGetStatusCanceledPurgeRead(window, binding,
            R.StatusCanceledPurgeReadPhase.SelectedDeletedPresent, task, out _)).IsFalse();
        await Assert.That(f.Collector.TryGetStatusCanceledPurgeIndependentRead(window, binding,
            R.StatusCanceledPurgeIndependentReadPhase.SelectedDeletedPresent, task, out _)).IsFalse();
        await Assert.That(f.Collector.TryGetStatusPendingPurgeRead(window, binding,
            R.StatusPendingPurgeReadPhase.SelectedDeletedPresent, task, out _)).IsFalse();
        await Assert.That(f.Collector.TryGetStatusPendingPurgeIndependentRead(window, binding,
            R.StatusPendingPurgeIndependentReadPhase.SelectedDeletedPresent, task, out _)).IsFalse();
        await Assert.That(f.Collector.TryGetStatusPendingPurgeCancellationRead(window, binding,
            R.StatusPendingPurgeCancellationReadPhase.SelectedDeletedPresent, task, out _)).IsFalse();
    }
}
