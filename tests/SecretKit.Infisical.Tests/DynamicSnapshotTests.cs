using System.Collections;
using SecretKit.Infisical.Dynamic;

namespace SecretKit.Infisical.Tests;

public sealed class DynamicSnapshotTests
{
    [Test]
    public async Task UnknownRoleScopeCannotDefaultToANamespacedOrClusterRole()
    {
        await Assert.That(() =>
        {
            using var profile = new NativeKubernetesDefinitionProfile(nameSpace: "ns", role: "role", (NativeKubernetesRoleScope)99, []);
        }).Throws<ArgumentOutOfRangeException>();
    }

    [Test]
    [Arguments(1)]
    [Arguments(3)]
    public async Task MetadataAndAtlasRejectCollectionsThatChangeSizeDuringCopy(int count)
    {
        var metadata = new NativeDynamicMetadata("key");
        var role = new NativeAtlasRole(databaseName: "db", roleName: "role");
        var scope = new NativeAtlasScope(name: "cluster", type: "type");
        await Assert.That(() => new NativeDynamicDefinitionOptions(
            metadata: new ChangingList<NativeDynamicMetadata>(count, metadata))).Throws<ArgumentException>();
        await Assert.That(() =>
        {
            using var profile = new NativeAtlasDefinitionProfile(adminPublicKey: "public", adminPrivateKey: "private", groupId: "group",
                new ChangingList<NativeAtlasRole>(count, role), []);
        }).Throws<ArgumentException>();
        await Assert.That(() =>
        {
            using var profile = new NativeAtlasDefinitionProfile(adminPublicKey: "public", adminPrivateKey: "private", groupId: "group",
                [role], new ChangingList<NativeAtlasScope>(count, scope));
        }).Throws<ArgumentException>();
    }

    private sealed class ChangingList<T>(int count, T value) : IReadOnlyList<T>
    {
        public int Count => count;
        public T this[int index] => value;
        public IEnumerator<T> GetEnumerator()
        {
            yield return value;
            yield return value;
        }
        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }
}
