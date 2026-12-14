# Configuration and runtime

> **Audience:** .NET application developers, operators and AI coding assistants
> **Status:** Implemented composition APIs; in development, not ready for production
> **Owner:** SecretKit maintainers
> **Last verified:** 2026-11-01 source review and 69 passing offline Configuration tests; no native qualification
> **Source anchors:** [Loader](../../src/SecretKit.Extensions.Configuration/Snapshots/SecretSnapshotLoader.cs), [selection](../../src/SecretKit.Extensions.Configuration/Snapshots/SecretSelection.cs), [handle](../../src/SecretKit.Extensions.Configuration/Snapshots/SecretSnapshotHandle.cs), [export](../../src/SecretKit.Extensions.Configuration/Export/SecretConfigurationExport.cs)

Use `SecretKit.Extensions.Configuration` to collect required values asynchronously
and pin one local generation for a multi-key operation. Export to `IConfiguration`
only when ordinary plaintext strings are acceptable. The package does not choose
an identity, install refresh policy, start a worker or activate application clients.
Core/provider reads do not require this optional package.

The [prepared owner](../../src/SecretKit.Extensions.Configuration/Export/PreparedSecretConfiguration.cs)
and [collection options](../../src/SecretKit.Extensions.Configuration/Snapshots/SecretCollectionOptions.cs)
compose the same loader/generation/export boundaries, not a second lifecycle.

## Select required groups explicitly

Each `SecretSelection(consumerKey, reader, reference, presencePolicy)` binds an application key to
one `ISecretReader` and a `SecretReference` belonging to that reader's authority.
An authority mismatch throws during selection construction. A loader requires
at least one selection, copies the selection list and rejects duplicate consumer
keys with **ordinal, case-sensitive** comparison. `Password` and `password` are
different consumer keys; reads through a handle require the exact spelling.

The default presence policy is `SecretPresencePolicy.Required`. Select
`SecretPresencePolicy.Optional` only when an explicit provider `Absent` result
is acceptable. Denied, invalid, expired and unavailable inputs still reject the
whole collection. An absence-only optional generation is complete and replaces
old presence. There is no fallback principal or local-default rescue path.

Keep independent optional feature groups in separate loaders when their failure
must not block startup-required settings. Optional absence and application
feature activation remain different decisions.

Use references and readers selected by trusted application configuration. An
administrative read does not prove delivery to the intended runtime identity.
The [provider guides](providers/infisical.md) describe native references;
[Azure Key Vault](providers/azure-key-vault.md) and
[management](providers/management.md) have distinct identity boundaries.

## Await collection before constructing dependent services

`RefreshAsync(CancellationToken)` defaults to serial reads and always serializes
concurrent collections on the same loader. It returns
`SecretOutcome<long>`: success contains the newly published local generation
number; failure preserves the selected `Error`, including its code, optional
retry advice, and protected correlation on the returned outcome.

Pass `SecretCollectionOptions` as the loader's optional third argument to choose
bounded concurrency (default 1, range 1-32), selection count (default 1000, range
1-10000), UTF-8 payload bytes (default 16 MiB, range 1 KiB-64 MiB), and collection
timeout (default one minute, positive and at most ten minutes). Timeout starts
after serialized admission, not while waiting behind another collection.

The contiguous ordinal window bounds unresolved/staged reads. Outcomes and
material accounting follow input order, not completion order. A terminal failure
stops admission, and already started work drains without canceling earlier
ordinals solely because a later read failed. One complete valid candidate is
published; local coherence is not remote transaction isolation. Payload limits
do not bound total heap use, upstream allocations or pinned older generations.

This fragment accepts an already selected reader and two authority-bound
references. It returns a caller-owned handle; disposing the temporary loader
does not invalidate that acquired generation.

```csharp
using SecretKit.Core;
using SecretKit.Extensions.Configuration;

static async Task<SecretSnapshotHandle> PrepareRequiredAsync(
    ISecretReader reader,
    SecretReference username,
    SecretReference password,
    CancellationToken cancellationToken)
{
    using var loader = new SecretSnapshotLoader(
    [
        new SecretSelection("username", reader, username),
        new SecretSelection("password", reader, password)
    ]);
    SecretOutcome<long> result = await loader.RefreshAsync(cancellationToken);
    if (!result.IsSuccess)
        throw new InvalidOperationException($"Required settings: {result.Error!.Code}.");
    return loader.Acquire();
}
```

Await this method before registering or starting services that need those values.
For example, within an async startup method with the inputs above:

```csharp
using SecretSnapshotHandle generation = await PrepareRequiredAsync(
    reader, username, password, cancellationToken);
using SecretRead user = generation.Read("username");
using SecretRead credential = generation.Read("password");
// Validate and construct the application dependency here, from this one handle.
// Reveal() is deliberate plaintext access, not required for protected copies.
```

Use a longer-lived loader when the application needs further refreshes. Call
`RefreshAsync` explicitly, inspect its outcome, then `Acquire()` the current
generation. Before the first successful collection, `Acquire()` throws
`InvalidOperationException`; a failed first attempt creates no usable generation.

### Failure and cancellation

Publication requires each present read to succeed with `SecretValidity.Valid`
and every absence to be explicitly optional. Unknown
or other non-valid validity becomes `Invalid`; expired validity becomes `Expired`.
The loader requires the returned observation to retain the exact requested
`SecretReference` object and rechecks all supplied expiry deadlines at collection
completion. A same-authority wrong object, reconstructed reference or foreign
reference is rejected as `Invalid` before copying material. Rejected reads and
partial candidates are disposed, never published; acquired old handles and copies
remain usable.

A failed refresh preserves the previous generation. An unexpected reader
exception becomes `Unavailable` without exposing its message or inner exception.
`LastAttempt` records start and completion times, `State`, `ErrorCode`,
`RetryAfter`, and whether optional rejection detail exceeded its budget. It
never retains the error object, protected correlation, material, or keys. Retry
advice is evidence for host policy, not an automatic retry instruction.

Cancellation propagates as `OperationCanceledException`, disposes candidate
material and preserves the previous generation. Cancelling a queued collection
does not cancel the one already running; a cancellation before entering collection
does not create a new attempt record. Give remote reads a caller-controlled
deadline. Caller cancellation takes precedence over a collection deadline;
the deadline returns a new `DeadlineExceeded` error without earlier retry advice or correlation. Cancellation or deadline
stops the ordered wait, even if the first reader ignores its token. After
stopping, the loader allows **one 100 ms cleanup grace** for the whole window,
using the same `TimeProvider`. Completed deliveries are disposed independently;
a late success is disposed and a late fault observed, never published.

While any abandoned read is still settling, another refresh on **that loader**
returns `Unavailable/CollectionLimitExceeded` without starting I/O. Once all
have settled, the next caller may refresh normally. A reader that never settles
can therefore exhaust this loader's capacity indefinitely, but cannot multiply
outstanding reads through repeated refreshes. The loader cannot preempt a reader
that blocks synchronously before returning its asynchronous operation. Unexpected
reader cancellation is a sanitized transport failure unless caller/deadline
cancellation is observable. Loader disposal prevents publication and future acquisition, but does
not itself cancel reader I/O or dispose supplied readers/transports.

## Pin one generation, then release each owner

Use separate loaders for independent feature groups. Within a group a
failed required read or an ambiguous optional 404 prevents the entire refresh.
Keep an old generation only within your freshness policy. When replacing
an expired runtime, authenticate the new owner and validate every required
selection before directing work to it. Stop accepting results from retired
owners, drain pinned handles and then dispose the old dependencies. Explicit
configuration export creates ordinary plaintext strings that can outlive
these owners.

`Acquire()` pins the current generation. `handle.Read(consumerKey)` returns a
`SecretRead` with an independent `SecretMaterial` copy and the actual
`SecretObservation`; dispose every returned read. A key not selected in that
generation throws `ArgumentException`.

`handle.ReadOutcome(consumerKey)` returns an independently owned successful read
or `Absent` for a declared optional absence. Dispose a successful result's value.
`Read` throws a fixed `InvalidOperationException` for absence. Unknown keys and
disposed handles remain misuse. `Count` counts present selections;
`SelectionCount` includes declared absent selections.

`handle.TryGetObservation(consumerKey, out observation)` inspects the immutable
provider metadata without cloning material or allocating a read. It returns
false and null for a declared optional absence. Unknown keys and disposed handles
still throw. The generation coordinator uses this path to inspect expiry.

Replacing or disposing the loader releases its ownership of the old storage,
but handles keep it alive. Disposing a handle is idempotent and prevents further
reads through that handle; copies already returned remain valid until their own
disposal. Dispose handles promptly rather than retaining retired generations
indefinitely. SDK-owned UTF-8 buffers clear on final release; this cannot
erase upstream parser strings or caller-created plaintext.

`Generation`, `CollectionStartedAt`, `CollectionCompletedAt`, `Count` and `SelectionCount` describe
the local collected set. Each read retains its observed provider version,
reference and validity metadata. Unknown provider versions remain unknown.
Serial reads may observe different
remote moments. A local generation is not a provider transaction, native resource
revision or proof that related credentials changed together.

Acquisition and handle reads do not perform fresh remote reads or revalidate age
and expiry. Retaining a previous generation is not permission to use stale
credentials indefinitely. The application must enforce its own age, expiry,
failure and readiness budgets, including during long-running operations.

## Opt into plaintext IConfiguration separately

For deliberate client reuse, see the runnable
[bootstrap composition](../../samples/RuntimeConfiguration/BootstrapScenario.cs)
and its [operating choices](../../samples/RuntimeConfiguration/README.md).
It selects collection concurrency, selection/material bounds and timeout
explicitly, then runs repeated application work through one accepted client
lease without another provider read. A snapshot is reusable local storage,
not a hidden provider cache or evidence that remote permissions remain valid.

`SecretGenerationCoordinator<TClient>` accepts `collectionOptions` for both
CheckAgain and Enable collections. Its explicit FailClosed policy removes the
current client after a failed attempt; BoundedLastKnown retains only the accepted
client until its original maximum age or earlier supplied expiry. Inspect
`LastAttemptState` and `LastErrorCode` alongside `Freshness` and `UsableUntil`.
Before a collection, the state is `NotAttempted`, not an absence. A caller-canceled
attempt is `Canceled` with no error code. A returned `Pending` error is a failed
attempt, not an activation or permission to replay. An active stale generation
does not make a denied read or failed application validation successful.
`CheckAgainAsync` never activates the validated candidate or extends that deadline.
It cannot supersede an in-flight `EnableAsync`, and a check begun before a new
generation is published cannot overwrite that generation's observation.
Retirement failure of an older client is recorded separately from collection
failure: the healthy replacement remains acquirable, while coordinator disposal
still reports the unresolved cleanup failure with a bounded exception.
An acquired lease checks the deadline before each execution; running work retains
its ownership until completion and is not forcibly interrupted at expiry.

Identity replacement requires a newly constructed owner and authority-bound
references. Accept the replacement before routing new work, close old acquisition,
then release old leases and await retirement. The example and
[consumer characterization](../../tests/SecretKit.Consumer.Tests/ActivationRevisionTests.cs)
show separate owners; local revision numbers from different owners cannot be
compared as a global identity/version counter.

For one-shot ownership, first await
`PreparedSecretConfiguration.PrepareAsync(selections, options: options,
cancellationToken: cancellationToken)`. On success, dispose the returned owner.
`Read` and `ReadOutcome` provide material-only acquisition. Only an explicit
`Export(mapping)` creates the single borrowed root;
the prepared owner disposes root/export before its pinned handle and loader.
Borrowed readers and caller-held read copies retain independent lifetimes.

`SecretConfigurationMapping(consumerKey, configurationKey)` names each exported
key explicitly. Destination keys use **ordinal, case-insensitive** collision
checks before any material is read. Mapping `username` to `Service:User` and
`password` to `service:user` therefore fails even though the consumer keys differ.
There is no automatic secret-name conversion.

Every mapped selection is validated before any material is revealed. A declared
absent optional selection exports an explicit null entry, masking lower-priority
configuration instead of resurrecting an old/default secret. Unselected keys
remain misuse; absence is not an implicit mapping wildcard.

When layering defaults, add the `SecretConfigurationExport` source directly after
the lower-priority providers. `AddConfiguration(preparedRoot)` chains through the
`IConfiguration` indexer and treats null as not found, so it cannot preserve that
explicit-null mask. A prepared root still retains null presence in its own
provider; use the direct export-source API when composing a fallback hierarchy.

Given an acquired `generation` containing the two keys above:

```csharp
using Microsoft.Extensions.Configuration;
using SecretKit.Extensions.Configuration;

using var export = SecretConfigurationExport.Create(
    generation,
    [new("username", "Service:Username"), new("password", "Service:Password")]);
IConfigurationRoot authorityOnly = new ConfigurationBuilder().Add(export).Build();
using var configurationLifetime = (IDisposable)authorityOnly;
// Only explicitly mapped values are present; no environment/file fallback.
```

Preparation happens before attaching the source. `Build`, synchronous `Load`
and `IConfigurationRoot.Reload()` do not call the reader or refresh the loader.
The export owns strings, not the supplied handle; it neither retains nor disposes
that handle. The provider is read-only: setting configuration values throws
`NotSupportedException`.

An export is single-root: exactly one `Build` succeeds, including concurrent
builders. Later builds throw a fixed `InvalidOperationException` without
disposing or changing the winning provider. The slot is consumed when the source
returns its provider, even if a later sibling source fails to build the root.
Dispose the export after that failure; do not retry it in another builder.

For explicit replacement, keep the loader, export and root alive:

```csharp
SecretOutcome<long> refreshed = await loader.RefreshAsync(cancellationToken);
if (refreshed.IsSuccess)
{
    using SecretSnapshotHandle next = loader.Acquire();
    export.Replace(next);
}
// On failure, apply the application's stale-use/readiness policy.
```

Replacement prepares every original mapping, atomically swaps the provider's
string dictionary and signals reload. Missing keys, a disposed handle or another
preparation failure leave previous strings and the reload token unchanged.
Once the dictionary is published, notification cannot roll it back. If a reload
callback throws, replacement throws a fixed `InvalidOperationException` stating
that values were committed but notification failed, with no callback payload or
inner exception. New strings remain committed, including those callbacks already
observed; escaped strings retain their independent lifetimes.
Callbacks execute outside source/provider gates and can reenter reads,
replacement or disposal. Concurrent notifications tell consumers to re-read
current committed state; they do not deliver every intermediate generation.
Separate indexer reads can cross a reload and mix generations. Use one handle
or construct a consumer-owned immutable settings object from one handle when
multi-key coherence matters.

The dedicated root above avoids competing sources. If using a shared root,
deliberately control source order: later providers can override earlier ones.
Do not let environment, command-line or JSON defaults silently replace
authority-controlled keys.

`GetRedactedDebugView()` exposes only a count. Standard configuration debug views,
enumeration, options binding, serializers, logs and dumps can disclose exported
values and coordinates. Disposal of the export or configuration root drops the
provider's dictionary references; it does not erase strings, old options or
consumer fields. Source/root disposal prevents replacement and rebuild, and a
replacement losing to disposal cannot resurrect values. Reload is not proof
that an options consumer or client switched credentials.

## Application activation is a separate step

A published generation is collected material, not an enabled integration.
The application validates its requirements, constructs a candidate dependency
from one handle, performs any authorized bounded connectivity check, then
installs it only if the enable intent is still current. A later disable must
win over an older successful check. Retire old clients after their in-flight
work drains; refresh alone does not replace them.

The executable [bootstrap scenario](../../samples/RuntimeConfiguration/BootstrapScenario.cs)
shows separate required and optional groups, an authority-only export and a
pinned handle across refresh. Its
[SecretGenerationCoordinator<TClient>](../../src/SecretKit.Extensions.Configuration/Generations/SecretGenerationCoordinator.cs)
and [generation lease](../../src/SecretKit.Extensions.Configuration/Generations/SecretGenerationLease.cs)
are shipped by the optional Configuration package. They support fresh
`CheckAgainAsync` without activation, explicit `EnableAsync`, revision-checked
handover, fail-closed or bounded-last-known policy and lease-based retirement.
They do not supply a durable tenant model, persistence or fleet coordination.
The optional final `collectionOptions` constructor argument accepts the same
immutable `SecretCollectionOptions` as the loader. One selection governs mapping
validation and every Enable/Check again attempt, including concurrency, payload
and deadline limits. An over-budget candidate cannot activate. The short
[configuration reload sample](../../samples/ConfigurationReload/Program.cs)
demonstrates explicit limits and old/new generation leases.

A provider write acknowledgement, a collected generation, an active application
client and readiness evidence are different states. Keep administrative
provisioning separately authorized; neither collection failure nor downstream
activation failure makes a confirmed provider mutation safe to replay or undo.

## Evidence and next steps

Mechanics above are grounded in the linked implementation and these inspectable
tests:

- [ConfigurationTests](../../tests/SecretKit.Configuration.Tests/ConfigurationTests.cs):
  `AcquiredGenerationAndCopiesSurviveReplacementAndOwnerDisposal`,
  `PartialCollectionNeverPublishesAndPreservesBoundedFailure`,
  `QueuedCollectionCancellationCannotReplaceInFlightGeneration`,
  `ValidityDeadlineReachedDuringCollectionFailsClosed`,
  `ExportRejectsCaseInsensitiveMappingCollisionsBeforeReveal`,
  `FailedExportReplacementKeepsPreviousStringsAndDoesNotSignalReload` and
  `SynchronousLoadCannotCollectAndDisposedConfigurationCannotBeRepublished`;
  these tests also cover concurrent/single-use builds, disposal/reload reentry,
  committed notification failures and exact returned-reference rejection.
- [BootstrapAuthorityTests](../../tests/SecretKit.Consumer.Tests/BootstrapAuthorityTests.cs):
  required failure prevents construction; independent optional failure leaves
  the required consumer usable.
- [ActivationRevisionTests](../../tests/SecretKit.Consumer.Tests/ActivationRevisionTests.cs):
  a check does not enable a disabled feature; disable during a read or validation
  prevents late activation.

ConfigurationTests passed locally on 2026-10-27. Other linked suites were not
rerun for this change. Offline contract evidence does not establish remote snapshot,
downstream connectivity, deployment or production qualification.
See [current preview](current-preview.md) for dated evidence and open gates.
Next, compose [authentication and hosting](authentication-and-hosting.md), or
follow the installed [worker](../../tests/PackageQualification/Infisical.WorkerDemo/README.md) and
[web](../../tests/PackageQualification/Infisical.WebDemo/README.md) examples.
