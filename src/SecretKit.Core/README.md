# SecretKit.Core

BCL-only contracts for provider-selected reads, metadata inventory, bounded
outcomes, disposable material and mutation dispatch evidence. This development
preview makes no provider connection and discovers no credentials by itself.
Install `SecretKit.Infisical` for direct Infisical reads. It includes Core.
Choose Core alone for a library that accepts a host-provided reader.

## Consume a read

Integration fragment: `reader` is your selected `ISecretReader`, `reference` is a
`SecretReference` bound to its authority, and cancellation comes from the host.

```csharp
using SecretKit.Core;

using SecretRead read = await reader.GetSecretAsync(reference, cancellationToken);
int byteCount = read.Material.UseUtf8(static bytes => bytes.Length);
```

The former `TryGetSecretAsync` helper was removed. Use `ReadAsync` and branch
explicitly on `Absent` versus `Unknown`; only `Absent` establishes absence.
For a required read, `GetSecretAsync` throws `SecretUnavailableException` on
every failed outcome. Its message excludes provider payloads and protected
coordinates. Caller cancellation still propagates.

For explicit control, call `ReadAsync` and branch with `TryGetValue` or `Match`.
`GetValueOrThrow` returns the same successful value; none of these helpers copy or
dispose it. `SecretStatusExtensions` classifies statuses without authorizing retries.

## Own the material lifetime

`SecretMaterial.Use` and `UseUtf8` snapshot material before invoking a callback.
They support state arguments without captured closures. A concurrent or reentrant
`Dispose` cannot clear the callback snapshot while it is in use. Temporary buffers
are cleared when the callback returns or throws. Never retain callback spans.

Dispose each successful `SecretRead`. `Reveal()` creates an ordinary managed
string, and downstream copies are outside the SDK buffer lifetime. No managed
API promises process-wide erasure.

Metadata inventory is not value access or a point-in-time remote snapshot.
`MutationReceipt` is read-only dispatch evidence created by its owning adapter.
Adapter authors keep a private `MutationReceiptIssuer`; another issuer cannot
dispatch or settle its receipts. This is local misuse protection, not provider
authorization or a sandbox against hostile host-process code. Retry timing and
transient status alone never authorize replay after a possible remote effect.

See the [Core guide](https://github.com/islamu-ngo/SecretKit/blob/d465100b03841ac7e10f0dfa3d0df4374f464b61/docs/public/core-api.md),
[security and ownership](https://github.com/islamu-ngo/SecretKit/blob/d465100b03841ac7e10f0dfa3d0df4374f464b61/docs/public/security-and-ownership.md), and
[current preview](https://github.com/islamu-ngo/SecretKit/blob/d465100b03841ac7e10f0dfa3d0df4374f464b61/docs/public/current-preview.md).
