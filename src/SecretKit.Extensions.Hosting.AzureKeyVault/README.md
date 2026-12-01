# SecretKit.Extensions.Hosting.AzureKeyVault

Register a host-selected Azure Key Vault data-plane client with .NET dependency
injection. This development preview is **not NativeAOT-compatible or trimmable**.
The native client uses the official Azure SDK, whose wire model can create
managed plaintext strings that cannot be reliably erased.

## Select a vault and credential

In this fragment `services` is the host's `IServiceCollection`, `vaultUri` is
its trusted HTTPS vault origin, and `credential` is its explicitly selected
`Azure.Core.TokenCredential`. The package does not choose an identity.

```csharp
using Microsoft.Extensions.DependencyInjection;
using SecretKit.AzureKeyVault;
using SecretKit.Core;

services.AddKeyedSecretKitAzureKeyVault(tenantKey, options =>
{
    options.VaultUri = vaultUri;
    options.Credential = credential;
    options.OperationTimeout = TimeSpan.FromSeconds(5);
}).WithHealthChecks(); // optional; no vault contact

// Later, using the host's service provider, read only when the caller requests it.
var client = provider.GetRequiredKeyedService<AzureKeyVaultClient>(tenantKey);
var reader = provider.GetRequiredKeyedService<ISecretReader>(tenantKey);
var reference = new SecretReference(client.Authority, new AzureSecretAddress(secretName));
using var read = (await reader.ReadAsync(reference, cancellationToken)).GetValueOrThrow();
```

Use `AddSecretKitAzureKeyVault(configure)` for one unkeyed registration.
`AzureKeyVaultClient`, `ISecretReader` and `ISecretInventory` resolve to the
same singleton per registration in a container. Each key has its own authority;
a reference bound to another client is rejected locally. Other providers'
unkeyed readers and inventories remain available through `GetServices<T>()`.
Equal keys cannot register competing clients, readers or inventories, and the
wildcard key is not an identity selection.

## Validation, ownership and health

Registration captures the six option selections once. Changing the options
object later cannot switch origins, credentials or budgets. First resolution
constructs the native client and validates its settings; invalid selections
raise `OptionsValidationException`. Merely starting a host does not resolve
the client, perform a read or start a renewal loop.

The host owns its `Credential` and optional `Transport` (`HttpPipelineTransport`)
for the lifetime of all operations; SecretKit neither registers them as DI
services nor disposes them. When omitted, `Transport` uses the native pipeline.
`TimeProvider` defaults to the native system clock, not a clock inferred from DI.
`MaximumResponseBytes` defaults to 1 MiB; `OperationTimeout` defaults to no
additional cooperative deadline. Both settings are enforced by the native
client; this adapter adds no HTTP handler or retry policy.

`WithHealthChecks()` registers `secretkit-azure-keyvault` for the unkeyed client
and `secretkit-azure-keyvault-1`, `-2`, etc. in keyed registration order. The
check resolves the selected local client configuration. Healthy means the
configuration was valid; it does **not** establish authentication, permissions,
secret delivery or application readiness. Registration, construction and health
checks acquire no token and perform no network I/O.

This adapter references only `SecretKit.Core` and `SecretKit.AzureKeyVault`
within SecretKit. It adds no dependency on Azure.Identity, provider-neutral
HTTP resilience, Infisical or management clients. See the
[native Azure provider guide](../../docs/public/providers/azure-key-vault.md)
for explicit operations and offline versus live verification limits.
