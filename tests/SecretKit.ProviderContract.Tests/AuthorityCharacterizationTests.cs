using System.Reflection;
using SecretKit.Core;
using SecretKit.Infisical;

namespace SecretKit.ProviderContract.Tests;

public sealed class AuthorityCharacterizationTests
{
    [Test]
    public async Task EveryPortableCaseExercisesEachNamedAdapterExactlyOnce()
    {
        await Assert.That(Complete(Enum.GetValues<ProviderCase>())).IsTrue();
        Type[] suites = [typeof(PortableReadTests), typeof(PortableInventoryTests), typeof(InventoryAuthorityTests),
            typeof(InventoryBoundaryTests), typeof(AbsenceCharacterizationTests)];
        foreach (var method in suites.SelectMany(suite => suite.GetMethods()))
        {
            if (method.GetParameters().FirstOrDefault()?.ParameterType != typeof(ProviderCase)) continue;
            var rows = method.GetCustomAttributes<ArgumentsAttribute>().Select(attribute => attribute.Values).ToArray();
            await Assert.That(rows.Length).IsGreaterThan(0).Because(method.Name);
            // Material and status identify inputs. Provider-specific expected errors are outputs.
            foreach (var cases in rows.GroupBy(row => row.ElementAtOrDefault(1) is string or int ? row[1] : null))
                await Assert.That(Complete(cases.Select(row => (ProviderCase)row[0]!))).IsTrue().Because(method.Name);
        }

        await using var infisical = ProviderCases.Create(ProviderCase.Infisical);
        await using var azure = ProviderCases.Create(ProviderCase.AzureKeyVault);
        await Assert.That(infisical is InfisicalFixture).IsTrue();
        await Assert.That(azure is AzureFixture).IsTrue();
    }

    [Test]
    public async Task IncompleteDuplicateAndUnknownProviderCasesAreRejected()
    {
        await Assert.That(Complete([ProviderCase.AzureKeyVault])).IsFalse();
        await Assert.That(Complete([ProviderCase.Infisical, ProviderCase.Infisical])).IsFalse();
        await Assert.That(Complete([ProviderCase.Infisical, (ProviderCase)99])).IsFalse();
        await Assert.That(() => ProviderCases.Create((ProviderCase)99)).Throws<ArgumentOutOfRangeException>();
    }

    private static bool Complete(IEnumerable<ProviderCase> cases) =>
        cases.Order().SequenceEqual([ProviderCase.Infisical, ProviderCase.AzureKeyVault]);

    [Test]
    public async Task ScopeConstructionRejectsDistinctAuthorities()
    {
        var reader = new InertCapability();
        var inventory = new InertCapability();

        await Assert.That(() => new InfisicalSecretScope(reader.Authority, reader, inventory, new(projectId: "project", environment: "test")))
            .Throws<ArgumentException>();
    }

    [Test]
    public async Task ScopeConstructionAcceptsDistinctCapabilitiesSharingTheOwningAuthority()
    {
        var owner = new SecretAuthority();
        var reader = new InertCapability(owner);
        var inventory = new InertCapability(owner);
        await Assert.That(() => new InfisicalSecretScope(owner, reader, inventory, new(projectId: "project", environment: "test")))
            .ThrowsNothing();
        await Assert.That(() => new InfisicalSecretScope(new SecretAuthority(), reader, inventory, new(projectId: "project", environment: "test")))
            .Throws<ArgumentException>();
    }

    private sealed class InertCapability(SecretAuthority? authority = null) : ISecretReader, ISecretInventory
    {
        public SecretAuthority Authority { get; } = authority ?? new();

        public ValueTask<SecretOutcome<SecretRead>> ReadAsync(
            SecretReference reference, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("Construction must not read.");

        public ValueTask<SecretOutcome<SecretInventory>> InspectAsync(
            SecretInventoryScope scope, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("Construction must not inspect inventory.");
    }
}
