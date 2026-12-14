using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Tests;

public sealed class InfisicalSecretScopeTests
{
    [Test]
    public async Task SameAuthorityCanAddressDistinctProjectsAndFoldersWithoutChangingIdentity()
    {
        var reader = new Reader();
        var inventory = new Inventory(reader.Authority);
        foreach (var (project, folder) in new[] { ("first", "/a"), ("second", "/a"), ("first", "/b") })
        {
            var scope = new InfisicalSecretScope(reader.Authority, reader, inventory,
                new(projectId: project, environment: "test", folder));
            using var read = await scope.GetSecretAsync("same-key");
            var reference = read.Observation.Reference;
            var address = (InfisicalSecretAddress)reference.Address;
            await Assert.That(reference.BelongsTo(reader.Authority)).IsTrue();
            await Assert.That(address.ProjectId).IsEqualTo(project);
            await Assert.That(address.Folder).IsEqualTo(folder);
            await Assert.That(async () => await scope.ReadAsync("")).Throws<ArgumentException>();
        }
        await Assert.That(reader.Reads).IsEqualTo(3);
    }

    [Test]
    public async Task ScopeBindsCoordinatesAndPreservesOwnedReads()
    {
        var reader = new Reader();
        var inventory = new Inventory(reader.Authority);
        var scope = new InfisicalSecretScope(reader.Authority, reader, inventory, new(projectId: "canary-project", environment: "canary-env", folder: "/canary-folder"));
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
    public async Task ScopedReadPreservesAbsenceAndRequiredReadFailureDiagnosticsRemainCoordinateFree()
    {
        var reader = new Reader { ErrorCode = SecretErrorCode.Absent };
        var inventory = new Inventory(reader.Authority);
        var scope = new InfisicalSecretScope(reader.Authority, reader, inventory, new(projectId: "canary-project", environment: "canary-env"));
        await Assert.That((await scope.ReadAsync("canary-key")).Error?.Category).IsEqualTo(SecretErrorCategory.Absent);
        reader.ErrorCode = SecretErrorCode.Denied;
        try
        {
            using var read = await scope.GetSecretAsync("canary-key");
            throw new InvalidOperationException("Denied access returned a value.");
        }
        catch (SecretUnavailableException error)
        {
            await Assert.That(error.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
            await Assert.That(error.ToString().Contains("canary", StringComparison.Ordinal)).IsFalse();
        }
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        await Assert.That(async () => await scope.ReadAsync("canary-key", cancellation.Token)).Throws<OperationCanceledException>();
    }

    [Test]
    public async Task IncompleteInventoryNeverEstablishesAbsence()
    {
        var reader = new Reader { ErrorCode = SecretErrorCode.Denied };
        var inventory = new Inventory(reader.Authority) { Complete = false };
        var scope = new InfisicalSecretScope(reader.Authority, reader, inventory, new(projectId: "canary-project", environment: "canary-env"));
        var partial = (await scope.InspectAsync("missing", 1)).Value;
        await Assert.That(partial.IsComplete).IsFalse();
        await Assert.That(partial.MaximumItems).IsEqualTo(1);
        await Assert.That(partial.Selection.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(partial.Selection.Error?.Code).IsEqualTo(SecretErrorCode.NotFoundOrInaccessible);
        inventory.Complete = true;
        var complete = (await scope.InspectAsync("missing", 10000)).Value;
        await Assert.That(complete.IsComplete).IsTrue();
        await Assert.That(complete.Selection.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(inventory.RequestedLimits).IsEquivalentTo(new[] { 1, 10000 });
    }

    [Test]
    [Arguments(0)]
    [Arguments(10001)]
    public async Task OutOfRangeItemLimitsNeverScan(int maximumItems)
    {
        var reader = new Reader();
        var inventory = new Inventory(reader.Authority);
        var scope = new InfisicalSecretScope(reader.Authority, reader, inventory, new(projectId: "canary-project", environment: "canary-env"));
        await Assert.That(async () => await scope.InspectAsync("key", maximumItems)).Throws<ArgumentOutOfRangeException>();
        await Assert.That(inventory.RequestedLimits.Count).IsEqualTo(0);
    }

    [Test]
    public async Task FailedScanDoesNotReturnCompletenessOrSelection()
    {
        var reader = new Reader();
        var inventory = new Inventory(reader.Authority) { ErrorCode = SecretErrorCode.Denied };
        var scope = new InfisicalSecretScope(reader.Authority, reader, inventory, new(projectId: "canary-project", environment: "canary-env"));
        var result = await scope.InspectAsync("key");
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That(result.TryGetValue(out _)).IsFalse();
        await Assert.That(inventory.RequestedLimits.Count).IsEqualTo(1);
    }

    [Test]
    public async Task MetadataRetainsTheSelectedAuthorityAndRejectsForeignCoordinates()
    {
        var reader = new Reader();
        var inventory = new Inventory(reader.Authority) { Complete = false };
        var scope = new InfisicalSecretScope(reader.Authority, reader, inventory, new(projectId: "canary-project", environment: "canary-env"));
        inventory.Items = [new(new(reader.Authority, new InfisicalSecretAddress(projectId: "canary-project", environment: "canary-env", folder: "/", key: "key")),
            "7", DateTimeOffset.UnixEpoch, SecretValidity.Unknown)];
        reader.ErrorCode = SecretErrorCode.Denied;
        var result = await scope.InspectAsync("key");
        await Assert.That(result.IsSuccess).IsTrue();
        await Assert.That(result.Value.IsComplete).IsFalse();
        await Assert.That(result.Value.Selection.Value.Version).IsEqualTo("7");
        await Assert.That(result.Value.Selection.Value.Reference.BelongsTo(reader.Authority)).IsTrue();
        await Assert.That(inventory.RequestedLimits.Count).IsEqualTo(1);
        await Assert.That(reader.Reads).IsEqualTo(0);
        inventory.Items = [new(new(reader.Authority, new InfisicalSecretAddress(projectId: "foreign-project", environment: "canary-env", folder: "/", key: "key")),
            "8", DateTimeOffset.UnixEpoch, SecretValidity.Unknown)];
        await Assert.That((await scope.InspectAsync("key")).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        inventory.Items = [new(new(new SecretAuthority(), new InfisicalSecretAddress(projectId: "canary-project", environment: "canary-env", folder: "/", key: "key")),
            "7", DateTimeOffset.UnixEpoch, SecretValidity.Unknown)];
        var foreignAuthority = await scope.InspectAsync("key");
        await Assert.That(foreignAuthority.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(foreignAuthority.Error?.Code).IsEqualTo(SecretErrorCode.AuthorityMismatch);
    }

    private sealed class Reader : ISecretReader
    {
        public SecretAuthority Authority { get; } = new();
        internal int Reads { get; private set; }
        public SecretErrorCode? ErrorCode { get; set; }
        public ValueTask<SecretOutcome<SecretRead>> ReadAsync(SecretReference reference, CancellationToken cancellationToken = default)
        {
            Reads++;
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(ErrorCode is not { } code
                ? SecretOutcome<SecretRead>.Success(new(SecretMaterial.FromText("value-canary"),
                    new(reference, null, DateTimeOffset.UnixEpoch, SecretValidity.Valid)))
                : SecretOutcome<SecretRead>.Failure(new SecretError(code)));
        }
    }

    private sealed class Inventory(SecretAuthority authority) : ISecretInventory
    {
        public SecretAuthority Authority { get; } = authority;
        public bool Complete { get; set; } = true;
        public SecretErrorCode? ErrorCode { get; set; }
        public List<int> RequestedLimits { get; } = [];
        public SecretObservation[] Items { get; set; } = [];
        public ValueTask<SecretOutcome<SecretInventory>> InspectAsync(SecretInventoryScope scope, CancellationToken cancellationToken = default)
        {
            RequestedLimits.Add(((InfisicalInventoryScope)scope).MaximumItems);
            return ValueTask.FromResult(ErrorCode is not { } code
                ? SecretOutcome<SecretInventory>.Success(new(Items, startedAt: DateTimeOffset.UnixEpoch, completedAt: DateTimeOffset.UnixEpoch, Complete))
                : SecretOutcome<SecretInventory>.Failure(new SecretError(code)));
        }
    }
}
