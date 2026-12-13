# Core API reference

> **Audience:** .NET application developers and adapter authors
> **Status:** Implemented `SecretKit.Core` contract
> **Owner:** SecretKit maintainers
> **Evidence:** Core contract and portable provider tests; no native-provider qualification
> **Source anchors:** [Core source](../../src/SecretKit.Core/), [Core tests](../../tests/SecretKit.Core.Tests/)
>
> **Breaking preview change:** Branch on `IsSuccess` and inspect `Error.Code`
> on failure. The former status/reason pair is no longer a public Core contract.

`SecretKit.Core` defines common reads, metadata, material ownership and bounded
outcomes. It uses only the BCL. Authentication, remote coordinates, writes and
specialized lifecycle operations remain provider-native.

**Breaking preview change:** `TryGetSecretAsync` has been removed from the
portable reader extensions and the Infisical scope. Use `ReadAsync`, handle
`Absent` and `Unknown` separately, and dispose the value on success. Use
`GetSecretAsync` when any failed read should throw.

## Public type map

| Types | Contract and declaration |
| --- | --- |
| `ISecretReader` | Selected-authority asynchronous read; [declaration](../../src/SecretKit.Core/Reading/ISecretReader.cs) |
| `ISecretInventory`, `SecretInventory` | Bounded metadata collection. `ISecretInventory.Authority` identifies the instance to which its inventory scopes must belong; [declarations](../../src/SecretKit.Core/Inventory/ISecretInventory.cs) |
| `SecretAuthority`, `SecretAddress`, `SecretReference`, `SecretInventoryScope` | Instance authority and provider-owned coordinates; [declarations](../../src/SecretKit.Core/Authority/SecretReference.cs) |
| `SecretOutcome<T>` | A successful value or a closed failure, not both; [declaration](../../src/SecretKit.Core/Outcomes/SecretOutcome.cs) |
| `SecretError`, `SecretErrorCode`, `SecretErrorCategory` | Closed failure identity, derived category and retryability, and optional protected evidence; [declarations](../../src/SecretKit.Core/Outcomes/SecretError.cs) |
| `SecretCorrelationId` | Bounded identifier with explicit disclosure; [declaration](../../src/SecretKit.Core/Outcomes/SecretCorrelationId.cs) |
| `SecretMaterial` | Pinned, clearable UTF-8 storage and explicit exports; [declaration](../../src/SecretKit.Core/Material/SecretMaterial.cs) |
| `SecretRead`, `SecretObservation`, `SecretValidity` | Owned read plus value-free observations; [declarations](../../src/SecretKit.Core/Reading/SecretObservation.cs) |
| `MutationReceipt`, `DispatchEvidence` | Caller-held mutation dispatch evidence; [declarations](../../src/SecretKit.Core/Receipts/MutationReceipt.cs) |
| `MutationReceiptIssuer` | Adapter-owned instance capability for issuing and advancing local evidence; [declaration](../../src/SecretKit.Core/Receipts/MutationReceiptIssuer.cs) |
| `SecretCapabilityEvidence`, `CapabilityAvailability`, `PermissionEvidence`, `SecretEffect` | Independent implementation, permission, effect and verification claims; [declarations](../../src/SecretKit.Core/Outcomes/SecretCapabilityEvidence.cs) |

## Read from one authority

The common read signature is:

```csharp
ValueTask<SecretOutcome<SecretRead>> ReadAsync(
    SecretReference reference,
    CancellationToken cancellationToken = default);
```

`ISecretReader.Authority` exposes an opaque `SecretAuthority`. Construct a
`SecretReference` with that instance and a provider-specific `SecretAddress`.
`reference.BelongsTo(authority)` uses object identity, not matching names,
credentials or endpoint text. Creating a reference grants no remote permission.
Built-in adapters reject foreign authority or address types before dispatch.

References do not choose a network endpoint. An Infisical address, for example,
selects project/environment/folder/key within the client's trusted origin.
A new client requires new references; a comparable native revision does not
transfer reference authority.

A successful `ReadAsync` result must retain the **exact requested reference
object** in `SecretRead.Observation.Reference`. Equal-looking coordinates or a
new reference with the same authority do not satisfy this contract.
`SecretSnapshotLoader` checks `ReferenceEquals` before copying material, disposes
mismatched results and returns `Invalid` without replacing the current generation.
Previously acquired generations and copies remain valid.

See [getting started](getting-started.md#5-make-a-selected-infisical-read) for a
complete read fragment and [provider guides](providers/README.md) for addresses.

## Outcomes and exceptions

For an outcome created with `Failure(SecretError)`, use `Error.Code` to
distinguish cases such as `Absent` and `NotFoundOrInaccessible`. `Category`
and `IsRetryable` follow from that code; they are not independent inputs.
`RetryAfter` is advice about the condition, not permission to replay a write.
A deadline after possible dispatch is `DispatchDeadlineExceeded`, not an
ordinary local `DeadlineExceeded`. Keep the original mutation receipt.

An HTTP rejection can be known even when its optional error body is too large
to inspect. For example, a confirmed `403` can remain `Denied` with
`ResponseDetailLimitExceeded` set. That flag means the reader observed a byte
limit; it is not set just because the body was empty, malformed or unreadable.
It does not describe an oversized *successful* response or prove that an
uncertain mutation was rejected.

`ConvertFailure<TResult>()`, the `Match` overload accepting `SecretError`, and
`GetValueOrThrow()` preserve the same closed error, including any protected
correlation identifier. On failure, `GetValueOrThrow()` throws
`SecretUnavailableException`. Catch its base class `SecretKitException` to handle
SDK-defined exceptions and inspect `caught.Error.Code`. That catch does not
intercept caller cancellation or programming errors such as reading `Value` on
a failed outcome.

If you need JSON, serialize `caught.Error`, not the exception. `SecretError`
omits the protected correlation identifier from default JSON and formatting.
The exception itself is not a supported JSON payload.

`Success(value)` rejects null. A successful outcome has a `Value` and no
`Error`. A failure has an `Error`; accessing its `Value` throws
`InvalidOperationException`. Failures do not contain provider payloads or
exceptions.

| Failure classification | Meaning to preserve in consumer policy |
| --- | --- |
| `Absent` | The selected resource was reported absent; not a synonym for denied |
| `Denied` | Access or material visibility was denied |
| `Unavailable` | The operation could not be completed through the selected dependency |
| `Invalid` | Input, selected scope or returned identity contradicts the operation contract |
| `Throttled` | Rate-limited; optional `RetryAfter` is advisory timing, not replay permission |
| `Conflict` | A provider conflict was observed; no automatic overwrite is implied |
| `Pending` | The operation awaits a native step such as approval; not applied material |
| `Unknown` | Available evidence does not establish a safe result or effect |
| `Unsupported` | The selected operation or variant is not supported |
| `ContractNotEstablished` | A supported programmable contract has not been established |
| `EntitlementUnavailable` | The required provider entitlement is unavailable |
| `RecoveryRequired` | The current lifecycle cannot continue without explicit recovery |
| `Expired` | Material or credential lifetime has ended |

These are contract categories, not a universal HTTP mapping. Not every adapter
or operation produces every classification. Consult its native guide for response
mapping and supported variants.

Adapters create failures with `SecretOutcome<T>.Failure(new SecretError(code))`.
Use the most specific code supported by the evidence: for example, use
`AuthenticationRejected` for a confirmed authentication rejection, not for
every denial. Undefined codes, negative retry delays, and retry advice
incompatible with the selected code are rejected. Provider adapters bound
HTTP retry advice to 24 hours.

`ConvertFailure<TResult>()` forwards the existing error. Calling it on a
success throws without copying or disposing the successful value.

`SecretCorrelationId` accepts 1..128 ASCII letters, digits, hyphens, underscores
or dots (with `TryCreate` for non-throwing validation). Its `Reveal()` method exports an ordinary string. Default formatting
uses a fixed marker and outcome JSON ignores the correlation property. A valid
identifier can still be sensitive; it proves neither identity nor idempotency.
See [security and ownership](security-and-ownership.md).

Caller cancellation propagates as `OperationCanceledException`. Invalid
constructor arguments, disposed-object use and other programming errors can
still throw; a bounded outcome is not a blanket exception-suppression policy.
Handle cancellation at your application's lifecycle boundary, not by turning it
into `Absent`.

## Migration: operation effects and HTTP retry

`SecretOperationSemantics` describes an operation, not a transport policy.
`MayMutate` (the default enum value) forbids replay; `ReadOnly` does not grant
permission to retry. Core no longer references `System.Net.Http`.

HTTP hosts using the removed `SecretKitRequestOptions.NonIdempotentKey` should
upgrade the provider and Hosting packages together. Replace setting that key to
`true` with `request.Options.Set(SecretKitHttpPipeline.OperationSemanticsKey,
SecretOperationSemantics.MayMutate)`. The key belongs to `SecretKit.Extensions.Hosting`.
Hosts that previously relied on unmarked GET/HEAD retries now receive the first
outcome. For a verified, body-free observation on a retry-enabled named client,
set the request option before dispatch.

```csharp
using SecretKit.Core;
using SecretKit.Extensions.Hosting;

request.Options.Set(SecretKitHttpPipeline.OperationSemanticsKey, SecretOperationSemantics.ReadOnly);
```

Absent or malformed metadata, mutations, caller-counted attempts and any
content, including an empty body, rule out retry. A host that labels a mutation
as a read can repeat the effect. See [retry eligibility and ownership](authentication-and-hosting.md#opt-in-read-retry).

## Material and read ownership

`SecretRead` owns its `SecretMaterial`; disposing the read disposes that material.
The constructor takes ownership of the supplied material rather than copying it.
Built-in successful reads return independent owned material.

| `SecretMaterial` member | Ownership |
| --- | --- |
| `FromText(ReadOnlySpan<char>)` | Validates UTF-16 eagerly and encodes into owned pinned UTF-8 storage; cannot erase the input |
| `FromUtf8(ReadOnlySpan<byte>)` | Copies into independent pinned storage and validates that copy. Malformed input throws a sanitized `ArgumentException` |
| `GetUtf8ByteCount()` | Counts encoded payload bytes under the disposal gate without exporting a string |
| `TryCopyUtf8To(Span<byte>, out int)` | Writes the complete encoding or returns false with zero bytes; caller owns and clears destination |
| `Copy()` | Returns an independently owned material object; dispose it separately |
| `Reveal()` | Creates an ordinary managed plaintext string with an independent lifetime |
| `ExportCharacters()` | Returns an independent array; the caller must clear it |
| `Dispose()` | Clears owned UTF-8 storage; safe to call more than once |

Copying, revealing or exporting after disposal throws `ObjectDisposedException`.
Copies already made survive original disposal. Do not treat the outcome as
disposable: dispose its successful read.

Empty input is valid. Both constructors accept at most **1 MiB (1,048,576 bytes)
of UTF-8 per owner**. `FromText` checks the encoded byte count, not just the
character count. Over-limit input throws a sanitized `ArgumentException` before
the owned buffer is allocated. Providers can enforce smaller limits.
`FromText` rejects unpaired UTF-16 surrogates without normalizing valid text.
Keep the input stable until construction returns. A changed encoded length
causes the SDK to clear and reject the buffer. A same-length modification
can go undetected.
Insufficient export capacity leaves the destination unchanged.
Encoding errors contain neither fallback exceptions nor rejected input.
Exports racing disposal produce a complete copy or `ObjectDisposedException`.
Byte counts describe payload size, not total process memory or secure erasure.

The owned UTF-8 array uses the Pinned Object Heap, so compacting garbage collection
does not relocate it. `Use` and `UseUtf8` borrow independent snapshots taken under
the disposal gate and invoke callbacks outside that gate. Snapshots of at most
256 characters or bytes use stack storage; larger snapshots use ordinary arrays
that the GC may relocate. A callback may rely on the span's contents during the
call, not on a stable heap address.
Both are cleared when the callback returns or throws, without shared array pools.
Clearing an SDK buffer cannot erase copies left by relocation, caller inputs,
stack/register copies, TLS buffers, explicit exports or process dumps.

This standalone Core fragment demonstrates the array-export boundary with
synthetic, non-secret text:

```csharp
using SecretKit.Core;

using SecretMaterial material = SecretMaterial.FromText("documentation-example");
char[] characters = material.ExportCharacters();
try
{
    Console.WriteLine($"CHARACTER_COUNT_{characters.Length}");
}
finally
{
    Array.Clear(characters);
}
```

The example prints only a length. In an application, avoid logging lengths if
even that metadata is sensitive. Clearing this array or SDK storage does not
erase parser strings, exported strings, logs, dumps, or downstream copies.
See [security and ownership](security-and-ownership.md).

## Observations and inventory

`SecretObservation` holds a reference, optional provider version, observation
time, `SecretValidity`, and optional expiry. Validity is one of `Valid`,
`Disabled`, `NotYetValid`, `Expired`, or `Unknown`. A version string is not a
portable sequence number or cross-provider concurrency token.

`ISecretInventory.InspectAsync(scope, cancellationToken)` returns
`SecretOutcome<SecretInventory>`. A provider-specific `SecretInventoryScope`
binds selection to an authority.

`SecretInventory.Items` contains observations, never secret values.
`StartedAt`/`CompletedAt` record a collection window; `IsComplete` indicates
whether the bounded result is complete. Inventory is not a point-in-time snapshot.
Completeness within an admitted scope does not prove simultaneous remote state,
value-read permission, delivery, or application readiness.

Provider limits can truncate inventory; inspect `IsComplete` before treating it
as exhaustive. Use an actual selected read for runtime material access.

## Mutation receipts

Core defines no universal writer. Native mutation APIs use `MutationReceipt` to
keep dispatch evidence available even when a response is lost or cancellation
propagates. Create and retain a receipt **before** calling the operation.
Use its operation-specific factory where the provider supplies one.

| `DispatchEvidence` | What the caller knows |
| --- | --- |
| `NotDispatched` | The controlled send boundary has not been entered |
| `PossiblyDispatched` | A request may have reached the provider; effect is not settled |
| `Applied` | The operation's accepted response established its applied effect |
| `Pending` | A native pending result was observed |
| `Rejected` | The dispatched request was authoritatively rejected |
| `Conflict` | The dispatched request returned conflict evidence |

`MutationReceipt.IsFor(target)` matches the exact target object. It does not
match another reference merely because its coordinates are equal.
`LocalId` is a local correlation identifier, not a server idempotency key,
approval handle, durable journal or remote lookup token.

`BeginDispatch(target)` and `Record(evidence)` are adapter transition methods.
Application code must not call them to manufacture provider evidence.
Dispatch begins only once. No API resets an uncertain receipt for replay;
`Record` accepts only a terminal known observation from a possibly dispatched
state. Unsupported preconditions can fail before dispatch.

After transport loss or cancellation, inspect the retained receipt. A cancelled
task does not mean rollback. A fresh read may establish current state without
proving which writer caused it. Follow the native reconciliation procedure;
do not replay an uncertain mutation as a diagnostic.

## Capability evidence

`SecretCapabilityEvidence` separates:

- `Availability`: `Implemented`, `Unsupported`, or `ContractNotEstablished`.
- `Permission`: `NotChecked`, `Allowed`, or `Denied`.
- `Effect`: `ReadOnly`, `VersionCreating`, `CredentialIssuing`,
  `Administrative`, or `Destructive`.
- `RemotelyVerified`: false unless separately established.

Implementation is not permission, and permission is not remote conformance.
The record itself does not contact a provider or establish deployment facts.

## Behavioral evidence

The [Core tests](../../tests/SecretKit.Core.Tests/) cover independent copies,
redacted formatting/serialization, authority isolation and non-replayable
receipt transitions. The
[portable provider-contract tests](../../tests/SecretKit.ProviderContract.Tests/)
exercise common behavior through actual adapters with controlled responses.
Neither is a live-provider certification.
