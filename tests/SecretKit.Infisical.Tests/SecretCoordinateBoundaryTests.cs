using System.Collections;
using SecretKit.Core;

namespace SecretKit.Infisical.Tests;

public sealed class SecretCoordinateBoundaryTests
{
    [Test]
    [Arguments("a/b")]
    [Arguments("a%2fb")]
    [Arguments("a\\b")]
    public async Task InventoryCannotPublishAnUnaddressableDirectKey(string key)
    {
        using var wire = new InventoryWire(key);
        await using var connection = Phase5TestSupport.Client(wire);
        var inventory = new InfisicalInventoryClient(connection);
        var direct = await inventory.InspectAsync(new InfisicalInventoryScope(connection.Authority, projectId: "project", environment: "test", folder: "/"));
        var native = await inventory.InspectNativeAsync(new(connection.Authority, projectId: "project", environment: "test", folder: "/"));
        await Assert.That(direct.Error?.Code).IsEqualTo(SecretErrorCode.UncertainResponse);
        await Assert.That(native.Error?.Code).IsEqualTo(SecretErrorCode.UncertainResponse);
    }

    [Test]
    public async Task InventoryRejectsCoordinatesThatCannotFormDirectReferences()
    {
        var owner = new SecretAuthority();
        await Assert.That(() => new InfisicalInventoryScope(owner, projectId: "project/other", environment: "test", folder: "/")).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalInventorySelection(owner, projectId: "project", environment: "test%2fother", folder: "/")).Throws<ArgumentException>();
    }

    [Test]
    public async Task UnknownTraversalOrUnboundRecursionIsRejectedAtSelection()
    {
        var owner = new SecretAuthority();
        await Assert.That(() => new InfisicalInventorySelection(owner, projectId: "project", environment: "test", folder: "/",
            (InfisicalInventoryTraversal)99)).Throws<ArgumentOutOfRangeException>();
        await Assert.That(() => new InfisicalInventorySelection(owner, projectId: "project", environment: "test", folder: "/",
            InfisicalInventoryTraversal.Recursive)).Throws<ArgumentException>();
        await Assert.That(new InfisicalInventorySelection(owner, projectId: "project", environment: "test", folder: "/").Traversal)
            .IsEqualTo(InfisicalInventoryTraversal.Direct);
    }

    [Test]
    public async Task ReminderOmissionCannotImplicitlyClearAndContradictionsAreRejected()
    {
        await Assert.That(new InfisicalBulkSecret("key").ClearReminder).IsEqualTo(InfisicalReminderClearFields.None);
        await Assert.That(() => new InfisicalBulkSecret("key", clearReminder: (InfisicalReminderClearFields)4))
            .Throws<ArgumentException>();
        await Assert.That(() => new InfisicalBulkSecret(key: "key", reminderNote: "note",
            clearReminder: InfisicalReminderClearFields.Note)).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalBulkSecret("key", reminderRepeatDays: 1,
            clearReminder: InfisicalReminderClearFields.RepeatDays)).Throws<ArgumentException>();
    }

    [Test]
    public async Task BulkInputOnlyPublishesTheValidatedSnapshot()
    {
        var tags = new ChangingList<string>("tag", null!);
        var metadata = new ChangingList<InfisicalSecretMetadata>(new("metadata"), null!);
        var input = new InfisicalBulkSecret("key", metadata: metadata, tagIds: tags);
        await Assert.That(input.TagIds!.Single()).IsEqualTo("tag");
        await Assert.That(input.Metadata!.Single().Key).IsEqualTo("metadata");
    }

    private sealed class ChangingList<T>(T first, T later) : IReadOnlyList<T>
    {
        private bool _observed;
        public int Count => 1;
        public T this[int index] => index == 0 ? first : throw new ArgumentOutOfRangeException(nameof(index));
        public IEnumerator<T> GetEnumerator()
        {
            T item = _observed ? later : first;
            _observed = true;
            yield return item;
        }
        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    private sealed class InventoryWire(string key) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Phase5TestSupport.Json(200, new { secrets = new[] { new { secretKey = key } } }));
    }
}
