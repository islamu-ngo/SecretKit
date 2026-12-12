using Microsoft.Extensions.DependencyInjection;
using SecretKit.Core;
using SecretKit.Infisical;

namespace SecretKit.Extensions.Hosting.Infisical.Internal.Registration;

// Ephemeral validation result for one call; uses only registrations visible during that pass.
internal sealed class BorrowedAliases(InfisicalRuntimeSession runtime)
{
    private readonly Dictionary<Type, object> _instances = [];
    private readonly HashSet<object> _readers = new(ReferenceEqualityComparer.Instance);
    private readonly HashSet<object> _inventories = new(ReferenceEqualityComparer.Instance);

    internal void Observe(ServiceDescriptor descriptor)
    {
        if (descriptor.IsKeyedService) return;

        Type contract = descriptor.ServiceType;
        object? instance = descriptor.ImplementationInstance;
        if (contract == typeof(ISecretReader))
        {
            if (instance is not null) _readers.Add(instance);
            return;
        }
        if (contract == typeof(ISecretInventory))
        {
            if (instance is not null) _inventories.Add(instance);
            return;
        }
        bool? belongs = MatchesRuntime(contract, instance);
        if (belongs is null) return;
        if (belongs is false || (_instances.TryGetValue(contract, out object? previous) && !ReferenceEquals(previous, instance)))
            throw new InvalidOperationException("A different Infisical runtime contract is already registered.");
        _instances[contract] = instance!;
    }

    // Unknown contracts are unrelated. A known contract without a matching instance is a conflict.
    private bool? MatchesRuntime(Type contract, object? instance)
    {
        if (contract == typeof(InfisicalRuntimeSession)) return ReferenceEquals(instance, runtime);
        if (contract == typeof(InfisicalConnection)) return ReferenceEquals(instance, runtime.Connection);
        return MatchesView(contract, instance);
    }

    private bool? MatchesView(Type contract, object? instance) =>
        contract switch
        {
            _ when contract == typeof(InfisicalSecretClient) => instance is InfisicalSecretClient view && ReferenceEquals(view.Connection, runtime.Connection),
            _ when contract == typeof(InfisicalInventoryClient) => instance is InfisicalInventoryClient view && ReferenceEquals(view.Connection, runtime.Connection),
            _ when contract == typeof(InfisicalImportClient) => instance is InfisicalImportClient view && ReferenceEquals(view.Connection, runtime.Connection),
            _ when contract == typeof(InfisicalPolicyClient) => instance is InfisicalPolicyClient view && ReferenceEquals(view.Connection, runtime.Connection),
            _ => null
        };

    internal void Apply(IServiceCollection services)
    {
        var connection = runtime.Connection;
        var secrets = View(static c => new InfisicalSecretClient(c));
        var inventory = View(static c => new InfisicalInventoryClient(c));
        var imports = View(static c => new InfisicalImportClient(c));
        var policy = View(static c => new InfisicalPolicyClient(c));
        AddIfMissing(runtime);
        AddIfMissing(connection);
        AddIfMissing(secrets);
        AddIfMissing(inventory);
        AddIfMissing(imports);
        AddIfMissing(policy);
        if (!_readers.Contains(secrets)) services.AddSingleton<ISecretReader>(secrets);
        if (!_inventories.Contains(inventory)) services.AddSingleton<ISecretInventory>(inventory);

        T View<T>(Func<InfisicalConnection, T> create) where T : class =>
            _instances.TryGetValue(typeof(T), out object? existing) ? (T)existing : create(connection);

        void AddIfMissing<T>(T instance) where T : class
        {
            if (!_instances.ContainsKey(typeof(T))) services.AddSingleton(instance);
        }
    }
}
