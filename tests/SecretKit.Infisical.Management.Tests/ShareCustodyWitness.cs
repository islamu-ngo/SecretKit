using System.Runtime.CompilerServices;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Tests;

internal static class ShareCustodyWitness
{
    // Observe, without taking ownership, the real scalar acquired by the generated reader.
    // A share result is not constructed until admission succeeds, so it cannot expose this owner.
    internal static SecretMaterial SingleOwner(WireMaterialScope scope) => Owned(scope).Single();

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_owned")]
    private static extern ref List<SecretMaterial> Owned(WireMaterialScope scope);
}
