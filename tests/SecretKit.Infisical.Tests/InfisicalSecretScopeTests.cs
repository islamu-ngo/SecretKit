using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Tests;

public sealed class InfisicalSecretScopeTests
{
    [Test]
    public async Task ScopeBindsCoordinatesAndPreservesOwnedReads()
    {
        var reader = new Reader();
        var inventory = new Inventory();
        var scope = new InfisicalSecretScope(reader, inventory, "canary-project", "canary-env", "/canary-folder");
        using var read = await scope.GetSecretAsync("canary-key");
        var address = (InfisicalSecretAddress)read.Observation.Reference.Address;
        await Assert.That(address.ProjectId).IsEqualTo("canary-project");
        await Assert.That(address.Environment).IsEqualTo("canary-env");
        await Assert.That(address.Folder).IsEqualTo("/canary-folder");
        await Assert.That(address.Key).IsEqualTo("canary-key");
        await Assert.That(read.Observation.Reference.BelongsTo(reader.Authority)).IsTrue();
        await Assert.That(read.Material.Reveal()).IsEqualTo("value-canary");
        await Assert.That(JsonSerializer.Serialize(scope).Contains("canary", StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    public async Task OnlyAbsenceBecomesNullAndFailureDiagnosticsRemainCoordinateFree()
    {
        var reader = new Reader { Status = SecretStatus.Absent };
        var inventory = new Inventory();
        var scope = new InfisicalSecretScope(reader, inventory, "canary-project", "canary-env");
        await Assert.That(await scope.TryGetSecretAsync("canary-key")).IsNull();
        reader.Status = SecretStatus.Denied;
        try
        {
            using var read = await scope.TryGetSecretAsync("canary-key");
            throw new InvalidOperationException("Denied access returned a value.");
        }
        catch (SecretUnavailableException error)
        {
            await Assert.That(error.Status).IsEqualTo(SecretStatus.Denied);
            await Assert.That(error.ToString().Contains("canary", StringComparison.Ordinal)).IsFalse();
        }
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        await Assert.That(async () => await scope.ReadAsync("canary-key", cancellation.Token)).Throws<OperationCanceledException>();
    }

    [Test]
    public async Task IncompleteInventoryNeverEstablishesAbsence()
    {
        var reader = new Reader { Status = SecretStatus.Denied };
        var inventory = new Inventory { Complete = false };
        var scope = new InfisicalSecretScope(reader, inventory, "canary-project", "canary-env");
        await Assert.That((await scope.InspectAsync("missing")).Status).IsEqualTo(SecretStatus.Unknown);
        inventory.Complete = true;
        await Assert.That((await scope.InspectAsync("missing")).Status).IsEqualTo(SecretStatus.Unknown);
    }

    [Test]
    public async Task MetadataRetainsTheSelectedAuthorityAndRejectsForeignCoordinates()
    {
        var reader = new Reader();
        var inventory = new Inventory();
        var scope = new InfisicalSecretScope(reader, inventory, "canary-project", "canary-env");
        inventory.Items = [new(new(reader.Authority, new InfisicalSecretAddress("canary-project", "canary-env", "/", "key")),
            "7", DateTimeOffset.UnixEpoch, SecretValidity.Unknown)];
        reader.Status = SecretStatus.Denied;
        var result = await scope.InspectAsync("key");
        await Assert.That(result.IsSuccess).IsTrue();
        await Assert.That(result.Value.Version).IsEqualTo("7");
        await Assert.That(result.Value.Reference.BelongsTo(reader.Authority)).IsTrue();
        await Assert.That(reader.Reads).IsEqualTo(0);
        inventory.Items = [new(new(reader.Authority, new InfisicalSecretAddress("foreign-project", "canary-env", "/", "key")),
            "8", DateTimeOffset.UnixEpoch, SecretValidity.Unknown)];
        await Assert.That((await scope.InspectAsync("key")).Status).IsEqualTo(SecretStatus.Invalid);
        inventory.Items = [new(new(new SecretAuthority(), new InfisicalSecretAddress("canary-project", "canary-env", "/", "key")),
            "7", DateTimeOffset.UnixEpoch, SecretValidity.Unknown)];
        var foreignAuthority = await scope.InspectAsync("key");
        await Assert.That(foreignAuthority.Status).IsEqualTo(SecretStatus.Invalid);
        await Assert.That(foreignAuthority.Reason).IsEqualTo(SecretFailureReason.AuthorityMismatch);
    }

    private sealed class Reader : ISecretReader
    {
        public SecretAuthority Authority { get; } = new();
        internal int Reads { get; private set; }
        public SecretStatus Status { get; set; } = SecretStatus.Success;
        public ValueTask<SecretOutcome<SecretRead>> ReadAsync(SecretReference reference, CancellationToken cancellationToken = default)
        {
            Reads++;
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(Status == SecretStatus.Success
                ? SecretOutcome<SecretRead>.Success(new(SecretMaterial.FromText("value-canary"),
                    new(reference, null, DateTimeOffset.UnixEpoch, SecretValidity.Valid)))
                : SecretOutcome<SecretRead>.Failure(Status));
        }
    }

    private sealed class Inventory : ISecretInventory
    {
        public bool Complete { get; set; } = true;
        public SecretObservation[] Items { get; set; } = [];
        public ValueTask<SecretOutcome<SecretInventory>> InspectAsync(SecretInventoryScope scope, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(SecretOutcome<SecretInventory>.Success(new(Items, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, Complete)));
    }
}
