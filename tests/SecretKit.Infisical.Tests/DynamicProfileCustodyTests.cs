using System.Collections;
using SecretKit.Infisical.Dynamic;

namespace SecretKit.Infisical.Tests;

public sealed class DynamicProfileCustodyTests
{
    [Test]
    [Arguments(1)]
    [Arguments(3)]
    public async Task ProfileAndOptionsRejectListsThatChangeSizeDuringCopy(int reportedCount)
    {
        var roles = new InconsistentList<string>(reportedCount, ["first", "second"]);
        await Assert.That(() =>
        {
            using var profile = new NativeElasticsearchDefinitionProfile("host", 443, username: "user", password: "input", roles);
        }).Throws<ArgumentException>();
        await Assert.That(() =>
        {
            using var option = new NativeCouchbaseScope("scope", roles);
        }).Throws<ArgumentException>();
    }

    [Test]
    public async Task ObjectCollectionFailureLeavesCallerOptionsUsable()
    {
        using var scope = new NativeCouchbaseScope("scope", ["collection"]);
        using var privilege = new NativeMilvusPrivilege(objectType: "object", privilege: "read");
        await Assert.That(() =>
        {
            using var bucket = new NativeCouchbaseBucket("bucket", new InconsistentList<NativeCouchbaseScope>(1, [scope, scope]));
        }).Throws<ArgumentException>();
        await Assert.That(() =>
        {
            using var profile = new NativeMilvusDefinitionProfile("host", 443, username: "user", password: "input",
                privileges: new InconsistentList<NativeMilvusPrivilege>(2, [privilege]));
        }).Throws<ArgumentException>();

        using var validBucket = new NativeCouchbaseBucket("bucket", [scope]);
        using var validProfile = new NativeMilvusDefinitionProfile("host", 443, username: "user", password: "input", privileges: [privilege]);
    }

    [Test]
    public async Task LateEncodingAndNestedCopyFailuresDoNotConsumeCallerOptions()
    {
        using var scope = new NativeCouchbaseScope("scope", ["collection"]);
        using var disposed = new NativeCouchbaseScope("disposed");
        disposed.Dispose();
        await Assert.That(() =>
        {
            using var bucket = new NativeCouchbaseBucket("bucket", [scope, disposed]);
        }).Throws<ObjectDisposedException>();
        await Assert.That(() =>
        {
            using var option = new NativeCouchbaseScope("scope", ["first", "second\ud800"]);
        }).Throws<ArgumentException>();
        await Assert.That(() =>
        {
            using var profile = new NativeElasticsearchDefinitionProfile("host", 443, username: "user", password: "input", ["first"], "ca\ud800");
        }).Throws<ArgumentException>();
        using var valid = new NativeCouchbaseBucket("bucket", [scope]);
    }

    private sealed class InconsistentList<T>(int count, T[] items) : IReadOnlyList<T>
    {
        public int Count => count;
        public T this[int index] => items[index];
        public IEnumerator<T> GetEnumerator() => ((IEnumerable<T>)items).GetEnumerator();
        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }
}
