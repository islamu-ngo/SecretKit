# SecretKit Runtime Contracts

> Audience: SDK implementers, security reviewers and consumer integrators
> Status: Runtime requirements with implemented subsets and planned local-readiness refinements
> Owner: SecretKit runtime and security maintainers
> Scope Reviewed: 2026-10-23; this documentation update runs no product checks
> Source Anchors: [architecture](SDK_ARCHITECTURE.md), [delivery](DELIVERY_AND_MAINTENANCE.md), [historical evidence](RESEARCH_EVIDENCE.md)

This proposal defines observable ownership and failure behavior without claiming a remote transaction, replay guarantee or process-wide plaintext protection.

## Implemented enterprise hardening

The optional HTTP retry handler requires explicit `ReadOnly` intent, a body-free
GET or HEAD and no caller-owned attempt count. Only the reviewed Infisical secret
read producer sets affirmative intent on SDK requests. A direct host declaration
is trusted. One handler can make one additional sequential attempt within the
original budget. This limit excludes host-installed handlers and transports.

Azure ARM operations share one [administrative context](../../src/SecretKit.AzureKeyVault.Management/Internal/AdministrationContext.cs)
per root. Claim consumes a receipt before transport admission. A spent receipt
can still say `NotDispatched`. Possible dispatch requires independent observation.
Neither local consumption nor a timeout establishes the remote effect.

[ADR-005](adr/ADR-005-enterprise-hardening-contracts.md) records current
operation-specific response acceptance, deliberate identity replacement, budget
evidence and support expansion gates. The prospective wording below remains
design context; it must not override the implemented source-backed subsets.
Strict acceptance validates required evidence, types and scope; authentication
permits bounded additive fields while rejecting duplicate members. It is not a
universal unknown-field rejection rule.

### Diagnostic observation boundary

Completed-operation spans, counters and durations use `ActivitySource` and
`Meter` with closed, material-free fields. A synchronous observer boundary
isolates the caller's ambient Activity, keeps caller baggage and tracestate
out of the callback's ambient Activity and emitted span, and restores the
caller's ambient Activity identity. It does not isolate arbitrary `AsyncLocal`
values or undo listener side effects on application objects.

Operation owners hold completed callback observations until their admission
leases or lifecycle permits are released. Child request budgets carry the
same publication owner. For host-controlled HTTP responses, lexical capture
covers transport dispatch, body reads, and response cleanup. Lexical capture
also remains for other opaque application callbacks and for the public
`InfisicalDiagnostics.Defer()` composition contract. Nested observations keep
their own completed intervals; reentrant observers do not recursively export.
Measurements remain independent of span sampling. Observers do not replace
primary cancellation or faults, or reclaim a result after custody has passed.

Hosting freezes a selected Infisical runtime at resolution; options reload
cannot change its principal. Replacement requires an explicitly admitted new
runtime and fresh authority-bound references, host-directed handover and
retirement of old accepted work. Infisical Hosting depends on Core, neutral Hosting and Infisical,
independently of Configuration. Azure Hosting depends on Core and the Azure
runtime and borrows the explicitly selected credential and transport. Its
optional health checks do not call the provider. JIT/net10.0 is the current
deployment posture; sovereign management and trimming/AOT remain gated.

Infisical request/response byte selections are independent (1 MiB defaults,
1 KiB..16 MiB each). Its 30-second default operation budget is positive and at
most one minute, including credentials through publication. Management factory
construction remains capped at 64 KiB independently of execution selection.
Azure null tags omit metadata changes; an empty dictionary explicitly clears
tags, with controlled readback and no-replay tests rather than live certification.
Exact source/test anchors and the limits of those observations are in ADR-005.

Each `AzureKeyVaultClient` serializes its value writes and native lifecycle
mutations. Reads, inventory, backup and lifecycle status use a separate SDK
pipeline with the same selected credential and guarded transport. They do not
wait for a write or acquire its receipt. A different client has its own write
pipeline; this is not a lock on the remote vault.

Only the issuing client and exact reference can spend a receipt's single
attempt. An admitted attempt canceled before dispatch (including while waiting
for another write) cannot be reused, but its evidence stays `NotDispatched`.
The body-free credential challenge does not change it. Only the authenticated
handoff of the bound SDK message at the admitted origin, revision, method and
path advances it to `PossiblyDispatched`. A lost response leaves the effect
uncertain and does not permit replay. Host credential or transport callbacks
must not await a nested write on the same client while holding its write turn.

The [local readiness contract](INFISICAL_LOCAL_READINESS.md) distinguishes
common read/version behavior from qualified native identity/revision.
`InfisicalClient.ReadNativeAsync` now provides independently owned raw,
non-imported material and an opaque native revision. Core remains portable and opaque; Infisical-specific revision and
authentication semantics remain typed in the provider package.

Qualified revisions bind trusted origin, returned resource `id`, namespace and
positive version, never client identity, observation time or a material hash.
Returned v4 `workspace`, `environment`, `secretPath`, `type` and `secretKey`
must agree with the selection. Missing required evidence is Unknown,
contradictory evidence Invalid and explicit hidden material Denied. No `_id`
alternate or request-to-observation substitution is admitted. Common reads
share acquisition/parsing and reject returned coordinate contradictions without
claiming a qualified revision for resolved/imported material. Inventory never
delivers material and rejects duplicate names or contradictory returned scope.

`InspectNativeAsync` adds protected direct metadata/revisions and ordered raw
import candidates through that same parser and transport. Imported observations
are never local writable references or resource-only revisions. Rotation state
is nullable; missing evidence does not become false. Structural completeness
describes only the selected visible view and collection window.

One call context owns the deadline and consumed-body byte/request/item/folder
allowances across serial traversal. Defaults are 1,000 entries, 100 folders
including root, 100 requests, 1 MiB, depth 20 and the client timeout. Admission
supports at most 10,000 entries, 1,000 folders/requests, 16 MiB and depth 20;
the timeout cannot exceed the client timeout. Canonical selected/returned paths
are bounded to 1,024 characters. Recursion requires the expected environment
UUID and returned direct-child ancestry; missing evidence or any reached bound
remains incomplete, never absence or a snapshot guarantee. Bytes consumed from
success, failure and discarded fields are charged before accumulation.

Application cache policy, tenant bindings, required/optional grouping, client
activation, Data Protection admission and replica convergence remain outside
the SDK. A selection's explicit optional policy admits proven absence only; it
is not an application optional-feature policy engine or a remote snapshot.
The current token-renewal session has no
implicit bootstrap callback or re-login policy.

## Material Ownership And Disposal

Core construction validates UTF-16 or UTF-8 eagerly and retains canonical UTF-8
in independent Pinned Object Heap storage. UTF-8 count/export uses those validated
bytes; insufficient capacity cannot publish a partial secret. Encoding
failures are fixed argument errors without fallback properties or inner exceptions.
Input, copied material and exported buffers retain independent lifetimes; empty
text is representable. All exports synchronize with this owner's disposal.
Callbacks use independent stack snapshots up to 256 elements or ordinary arrays,
execute outside the gate and clear their snapshots in `finally` without pooling.
Pinning keeps the owned array stationary. UTF-8 validation runs on the owned
copy. UTF-16 encoding must consume the complete input and write the measured
byte count before transfer. A failed transfer clears the new storage. Hosts
must keep input stable while copying because equal-length changes can escape
detection. Copies outside the owner's custody may move or outlive disposal.

The next [runtime adoption increment](RUNTIME_ADOPTION_SECURITY.md) requires
observable asynchronous app-client retirement outside locks and tests before
behavior changes. This is nonpackable consumer policy, not a new Core lifetime
or remote transaction guarantee.

Each successful material acquisition would return an independent caller-owned disposable copy. Two reads or two callers would never receive the same mutable/disposable material owner. Disposing one copy would clear its owned buffer and make further access fail; it would not invalidate another caller's copy or mutate cached storage. Explicit reveal/copy/export operations would delimit plaintext access. Generated record formatting, default serialization and exceptions would not expose material.

Material acquisition from a snapshot would occur through an acquired generation handle. That handle would pin internal immutable generation storage while acquisition was possible. Copies already returned would have independent lifetimes and would remain usable after the handle was released until their own disposal.

The proposed concurrency contract would linearize acquire versus retirement. Publication would atomically replace the current generation pointer only after all required entries were prepared. The old generation would become retired, prohibit new handle acquisition, and release its internal material storage only after every previously acquired handle released it. A handle release would be idempotent, with no counter underflow or double clearing. An acquisition racing with retirement would either acquire the old valid generation before retirement or acquire the new one, never obtain freed storage.

Snapshot disposal would retire its current generation and reject future acquisitions, not clear buffers under active readers. Disposing the snapshot would not dispose caller-owned clients, transports or material copies. Material reveal racing with its own disposal would either finish an explicitly synchronized copy or fail as disposed; it would never read an already cleared buffer. No borrowed mutable span would escape an owner lifetime.

Clearing SDK-owned buffers would be best effort within those buffers, not secure erasure of the process. Provider SDKs, parsers, HTTP handling and caller exports could create managed strings or other copies. GC, crash dumps and OS memory could retain them. There would be no promise that the wrapper's protection survives explicit export.

## Snapshots, Freshness And Coherence

Snapshot storage and application-client generations share one internal pin
counter. Publication starts with one pin. Under the owner's gate, acquiring a
handle or lease retains a live pin; detaching the current generation prevents
new acquisitions through that owner and drops its publication pin. Only the
transition from one pin to zero claims cleanup. Zero cannot be reopened.

- A snapshot handle keeps its dictionary readable after replacement. Final
  release synchronously clears the owned reads; copies already returned belong
  to their callers.
- An application lease takes a separate pin for each executing callback, so
  disposing the lease cannot retire the client beneath that callback. The
  coordinator and lease still enforce activation revision and admission deadline;
  final release runs asynchronous client retirement, with its own completion
  and diagnostics. Retirement failure of an old client does not undo a new publication.

An Infisical access token is an **independent copy**, not a pin. Renewal,
expiry, recovery and stop govern the session's own material; local stop is
not remote revocation. Explicit hosted maintenance schedules and joins renewal
work. Neither caller-held tokens nor the hosted worker delay credential
invalidation through the Configuration pin counter.

Integration-quality collection distinguishes declared required selections from
optional selections. Only optional Absent can coexist with successful material
in a complete generation. An absence-only generation is valid and replaces old
presence; mapped absence exports as an explicit null mask. Denial, invalidity,
expiry or unavailability never becomes absence. Presence-aware ReadOutcome
returns owned copies or declared absence; Read remains success-only.

Collection options default to one concurrent read, 1000 selections, 16 MiB of
encoded UTF-8 payload and one minute from serialized admission. Supported bounds
are concurrency 1-32, selections 1-10000, payload 1 KiB-64 MiB and a positive
duration at most ten minutes. Enumeration and retained candidate material are
bounded before allocation/copy; these are not total-heap guarantees.

A contiguous ordinal window bounds staged work. Reduction and material accounting
follow declaration order regardless of completion order. A terminal failure
stops further admission without canceling earlier ordinals. Caller cancellation
or the collection deadline interrupts the ordered wait. Cleanup of all unreduced
slots shares a single 100 ms grace on the injected clock. Already-started reads
retain their tokens and the loader's admission capacity until their outcomes have
been observed and any delivered material disposed. Late cleanup cannot publish,
change `LastAttempt`, or replace the primary error. Re-entry during settlement
returns `Unavailable/CollectionLimitExceeded` before starting reads. This is a
per-loader bound, not a way to terminate non-cooperative provider I/O.
Caller cancellation wins over deadline, which
wins over ordinary failure before publication. Unexpected reader cancellation
without a canceled operation is a sanitized transport failure. Before publishing
once, recheck exact references, validity, expiry, cancellation and retirement.

Prepared configuration owns its loader, pinned handle and optional single export/
root. Preparation performs asynchronous collection; export remains an explicit
managed-string transition. Validate every mapping before reveal and dispose
root/export before generation/loader. Readers and transports remain borrowed.

A coherent local multi-key operation would acquire one immutable generation and obtain all required keys through it. Separate calls to the current snapshot could observe different generations. Refresh would collect and validate all required entries, then publish once; failure would leave the previous generation unpublished as new, with truthful failure/freshness status.

Local generation identity would mean local publication coherence, not remote atomicity. Each observation would retain provider instance and scoped identity evidence, actual remote version identifiers where supplied, collection start/end times, and the consistency evidence available from that provider operation. Per-item observations from different remote instants would remain visible even inside one locally immutable generation. Missing versions would remain unknown, not be synthesized from material hashes.

Paginated inventory would record the collection window, page/result completeness and applicable limits. Concurrent remote changes could make it inconsistent. Unpaginated lists would still require response/item budgets and would not imply a transaction. Required point-in-time semantics would fail closed if unproven. If a provider supplied a supported snapshot/version contract, it would remain native until shared semantics were demonstrated.

Optional caching would be disabled by default and scoped by provider instance, trusted endpoint policy, identity/credential generation, address, namespace, version, resolution mode and consumption-validity policy. Cached storage would own its copies; callers would obtain independent copies. Eviction and shutdown would retire generation storage using the same handle rules. Cache state would not leak across identities, and TTL would not exceed a known validity boundary. Dynamic leased credentials would not silently enter a generic cache.

Fresh reads would bypass the material cache when requested and report actual observed versions and timing. Failed/denied reads would not become successful stale reads. Any explicitly permitted stale-use policy would expose staleness and its deadline; required fresh semantics would reject it. Provider success retrieving an expired Azure secret would not by itself prove normal consumption validity.

## IConfiguration Is Explicit String Export

The configuration adapter would first prepare a complete asynchronous export, then publish the selected key mapping and signal reload. It would not hide remote I/O in synchronous configuration loading.

Export would deliberately create ordinary strings. `IConfiguration` indexer reads would be per-key and would not guarantee that a multi-key consumer saw one generation while reload occurred. A caller needing coherent multi-key behavior would use an acquired SDK generation or an application-owned immutable typed object built from one generation, not a series of indexer reads.

Debug views, enumeration, options binding, validation exceptions and logs could expose exported values. Old options instances and consumer fields could retain old strings after reload. Clearing internal SDK buffers or disposing the configuration adapter would not erase those strings or restore wrapper protection. The host would own restrictions on debug endpoints, option dumps, serializers, instrumentation, dumps and logs. The adapter would not claim that `IOptions` rebinding equals fleet convergence.

## Outcomes And Cancellation Receipts

`SecretOutcome<T>.Reason` preserves closed material-free failure detail through
runtime projections and collection attempts. `RetryAfter` may accompany Throttled
or Unavailable; provider advice is clamped to 24 hours and never starts a retry.
Success has no reason or advice. Unknown dispatched effects retain their original
receipt; advisory timing cannot authorize mutation replay.

Infisical resource 404s and visible-inventory omissions return Unknown with
NotFoundOrInaccessible. Neither establishes resource absence or permits an
optional Configuration selection to publish absence. Authentication fixed-route
404s remain Unknown without inferring a missing identity. Core/Azure absence
semantics remain provider-specific.

Failures optionally carry a protected SecretCorrelationId. Its bounded ASCII
syntax is not a nonsensitivity claim; only Reveal explicitly exports it.
ConvertFailure<TResult> retains the same identifier, reason and advice.
Success conversion is rejected without changing value ownership; Match and
GetValueOrThrow do not export correlation. The Infisical decoder reads one
bounded error body at depth 16, rejects duplicate/type-invalid known fields and
maps only admitted classes. Messages/details are discarded; HTTP status and
already-recorded effect evidence remain authoritative.

Retry-After headers take precedence. Only a 429 with the exact documented
English wait-message grammar can supply body advice, bounded to 24 hours.
Malformed, negative, overflowing or arbitrary prose supplies no advice.
No 503 body prose schedules or authorizes an operation.

After dispatch, single or bulk acknowledgements with mismatched coordinates,
case-changed keys or malformed correlation return Unknown. Valid earlier bulk
rows retain their established per-item evidence. Pending is never promoted to
Applied and uncertain writes are not replayed.
Bulk source/destination selectors that collide under invariant capitalization
are rejected before dispatch to prevent ambiguous item attribution.

Expected provider outcomes would use bounded material-free states rather than arbitrary provider exception text. Success, absence, denied, unavailable, invalid, throttled, conflict, pending and unknown would be distinguishable where supported. Programming misuse would remain an argument/disposal error. Provider payloads, raw responses, credentials, sensitive addresses and vendor inner exceptions would not enter ordinary diagnostics.

The caller would obtain a caller-held operation receipt before dispatch. This order is essential: cancellation after send could prevent a return value, so a receipt created only in a successful response could not preserve uncertainty. The receipt contract would describe dispatch/effect evidence only; it would not add a lifecycle-native feature to Core.

| Proposed receipt phase | Evidence and permissible interpretation |
| --- | --- |
| Established / not dispatched | Local intent registered; dispatch has not crossed the recorded transport boundary |
| Dispatched / outcome not known | Request handed to transport; remote acceptance or effect is not yet established |
| Known | Supported response or observation establishes the recorded bounded outcome, including pending/rejected/applied as applicable |
| Unknown after dispatch | Cancellation, transport loss or incomplete evidence leaves effect unresolved |

The transition to dispatched would be recorded before handing the request to a transport capable of sending it. This conservative boundary would not pretend the SDK can prove which bytes a server received. Not dispatched could be claimed only when the operation never crossed that boundary. Receipt updates would be concurrency-safe and monotonic in evidence: a known effect already recorded would not be rewritten as no effect when cancellation arrived. A later supported observation could refine unknown to known without erasing the dispatch history.

Cancellation would propagate `OperationCanceledException` (OCE), not become absence, an ordinary outcome or a successful receipt return. The caller would still retain the previously obtained receipt. Cancellation after dispatch would never mean no write, rollback, revoked issuance or untouched destination. The receipt would contain no material, credential, payload or sensitive path. Provider IDs retained for supported reconciliation would be controlled metadata, not automatic log fields.

A local correlation ID would not be a provider idempotency key or remote query handle. Only actual provider-issued handles and documented supported observations could enable reconciliation. A subsequent value/version read might not uniquely identify which concurrent caller wrote it; ambiguity would remain unknown. No blind replay, read-then-write CAS, invented idempotency or cross-provider transaction would be offered.

Azure Set Secret could create a new version on each accepted call. Side-effecting transport retries would therefore be zero. A lost response would preserve uncertainty and require an explicitly authorized subsequent action based on supported evidence, not automatic submission of the same request.

The Azure adapters share only equivalent HTTP/transport failure classification
through Azure-owned linked source. Status zero and HTTP transport failures are
Unavailable; provider-local coordinate and response-budget failures are Invalid,
including their SDK-wrapped forms. Caller cancellation propagates at the adapter
boundary. Mutation receipt uncertainty takes precedence over ordinary read
classification; the shared classifier neither changes receipts nor replays work.

## Imports And Destination Approval Effects

The parent reports that the published Infisical import-create contract explicitly includes replication and approval effects. That functional fact must be mapped even when approval administration is outside admitted SDK scope; no backend/SDK source or source summary is needed to establish it.

The proposed native import result and receipt would distinguish:

1. Import resource created: the source/destination relationship exists as supported evidence shows.
2. Replication requested: delivery work was requested, not necessarily completed.
3. Destination approval pending: provider policy delays destination application.
4. Destination applied: supported destination evidence establishes application under the relevant scope/version.
5. Destination unknown: the response or available observation does not establish the destination outcome.

Import resource creation could coexist with pending or unknown destination state. A create response, requested replication or administrative source read would not prove intended-identity destination access. Approval, votes and merge/application would remain distinct even if no approval-policy/request/vote/merge module were shipped.

Missing approval-administration contracts would be vendor gates, not a reason to strip admitted import effects from the registry or pretend writes are immediate. No automatic bypass identity would be selected. An explicitly authorized native exception could be admitted only with its own supported contract and permissions.

## Client, Credential And Transport Ownership

The explicitly opened Infisical runtime owns its native client and token session.
Its caller-held open attempt retains actual native login evidence across failure
or cancellation. Lifetime policy is bound to the returned login, never inferred
from a zero maximum TTL. Token handoff requires admitted timing. No bootstrap is
retained for replay or re-login; late unpublished results are disposed.

DI runtime aliases use implementation-instance descriptors so container disposal
does not capture borrowed disposable children. Explicit maintenance registration
creates a container-owned helper only. Its stop deliberately ends the dedicated
session generation, but does not take aggregate disposal ownership.

Injected provider clients, `TokenCredential`, HTTP clients/handlers and other transports would be caller-owned unless an explicit ownership-transfer contract were selected. Registration or wrapping alone would not transfer ownership. SecretKit would dispose only resources it created or explicitly accepted by transfer, once and after in-flight use had drained according to the declared shutdown policy.

Immutable instance configuration would bind trusted endpoint/cloud, authority, credential generation and namespace. Supported reusable SDK clients would be shared only where their documented thread-safety contract permitted it. Mutable builders/options would not be shared as runtime state. Material ownership and credential ownership would remain separate.

Infisical uses one provider-local transport binding across reads, Universal/proof
login, renewal, dynamic lifecycle, rotation and management. SafeDefault owns its
transport, validates HTTPS (or explicit loopback development HTTP), disables
redirects/cookies/propagation, selects no ambient proxy and adds no replay.
SafeWithPrivateTrust copies public issuer data and preserves normal hostname,
validity and chain checks using only the selected roots. Revocation retains the
SocketsHttpHandler default NoCheck policy. SDK connections have a two-minute
pooled lifetime. Optional Proxy is explicit. Every Infisical runtime and
management request admits its bearer only when it is a 1-16,384 character RFC
6750 `b64token`; validation reads a cleared snapshot and a rejected token fails
before dispatch without being exported as a string. The Azure Key Vault
data-plane default transport applies the same redirect, cookie, propagation and
connection-lifetime defaults; Azure secret writes check the 25 KiB UTF-8 budget
and UTF-16 validity on owned material before any plaintext string is created.

Azure subscription discovery returns bounded
`ManagementInventory<SubscriptionObservation>` results under the selected
administrative identity, preserving provider order and explicit completeness.
Notification configuration and observations carry an optional validated
Microsoft Entra tenant/application audience pair; partial or invalid returned
bindings fail closed. Metadata does not establish effective permissions or
webhook delivery.

HostControlled(HttpClient/HttpMessageHandler) is deliberately arbitrary,
host-owned networking; HTTP, TLS relaxation, redirects/retries/cookies and
instrumentation may be selected by the host. No SDK enforcement is claimed inside
it. Reject conflicting SDK proxy settings. Build selected absolute requests on a
separate request-builder-only client; never mutate borrowed clients or nest two
sending HttpClient calls. Both modes retain typed authority, response budgets
and material/receipt contracts. Construction acquires no credentials. Receipts
identify SDK handoff, not a host pipeline's final destination or send count.
Process-wide diagnostics and already exported plaintext remain host boundaries.

Native request, response and duration budgets are independent. The cooperative
operation deadline spans credential acquisition, serialization, send and parse;
renewal also respects its earlier native request/expiry bound. Byte limits count
encoded body bytes and reject request overflow before handoff. Check cancellation
and deadline before dispatch/publication, including noncooperative late returns.
Owned work settles before cleanup, and known effect receipts remain monotonic.

For Azure, the proposed pipelines would disable upstream SDK-owned logging, content logging and distributed tracing through supported diagnostics options. Side-effect retries would have `Retry.MaxRetries = 0`; separately configured read/status operations could use bounded retries after admission. A status query would not resubmit an LRO-start request. Challenge-resource verification would remain enabled; `DisableChallengeResourceVerification` would not be enabled.

Host-owned credential, HTTP and OpenTelemetry instrumentation would remain the host's responsibility. Disabling Azure diagnostics would not silence separately configured exporters or erase material the host already revealed.

Endpoints would use HTTPS and normal certificate validation. Approved secure proxies/private endpoints and custom CA trust could be configured explicitly without disabling validation. Any development HTTP exception would be explicit, local and excluded from production claims. Redirects, next links, challenge resources and proxy authentication would not send credentials outside the configured trusted origin/cloud policy. No automatic TLS bypass, fallback endpoint or IP-family workaround would be inferred from Event.

## Authentication And Optional Host Maintenance

RenewAsync returns SecretOutcome<InfisicalTokenRenewal> and RevokeTokenAsync
returns SecretOutcome<InfisicalTokenRevocationReceipt>. Success reuses the native
receipt; failed outcomes retain no successful value. LastRenewal and the original
revocation receipt preserve evidence across failure and cancellation. Attempt
classification is independent of session usability: 429 is Throttled while the
session remains RecoveryRequired. Terminal calls invent no new attempt or ID.
Shared waiters receive the same outcome; one waiter's cancellation remains local.
Hosting exports closed reason/status only and stops maintenance after recovery.

The adapter would consume explicit credential/token/proof sources. Azure would accept caller-selected `TokenCredential`, not choose a hidden default credential chain. Infisical auth methods would be admitted individually; cloud proof creation and external federation would remain explicit host or approved integration responsibilities.

Normal token constraints would follow actual supported responses: expiry, maximum lifetime, use limits, periodic renewal and revocation are not interchangeable. Authentication could fail while configuration remained locally loaded; readiness would report this honestly without revealing the token.

An optional helper in SecretKit.Extensions.Hosting.Infisical would maintain admitted renewals only after explicit host startup. Provider client construction, DI registration, configuration export and a first read would not silently launch it. Concurrent renewal demand would share one in-flight renewal per instance/credential generation. Cancellation by one waiter would not cancel maintenance required by other authorized waiters; host shutdown would own the maintenance cancellation scope.

The helper would use injected time, bounded renewal scheduling and retries supported by the operation's effect/idempotency evidence. No layered replay loop, fallback identity or unlimited re-login would occur. An uncertain renewal would preserve receipt evidence and apply only an admitted recovery policy. Status would distinguish not started, ready, renewal due/in flight, degraded, expired/revoked, recovery required and stopped without token contents.

Shutdown would stop scheduling, cancel/drain in-flight work within a documented bound, retain truthful outcome evidence and dispose only owned resources. Fake-time tests and event barriers would cover renewal timing, single-flight behavior, maximum lifetime, waiter cancellation and shutdown; fixed sleeps would not prove those contracts.

The implemented Infisical read/dynamic/session/helper owners publish a shared
Task before running cancellation notification or async prefixes outside gates.
One injected-time deadline covers notification, drain and cleanup. Each caller
may cancel its own wait without canceling shared cleanup. Timeout remains
latched after eventual completion; callback faults cannot bypass cleanup or
escape through diagnostic prose/inner exceptions. Renewal uses an operation-owned
token copy and clears late candidates rather than publishing after stop.
Owned transport cleanup waits for accepted operations; borrowed resources remain
host-owned. A callback that never cooperates may leave cleanup pending.

After process restart an in-memory token would be lost. A consumed single-use bootstrap credential could not be assumed to log in again. Explicit authorized recovery would be required; the SDK would neither loop against consumed credentials nor persist plaintext tokens to disk. Optional renewal would not imply durability or unlimited authority.

## Bulk Operations

Each native bulk family would declare maximum item count, response/material budget, bounded parallelism and queue capacity. Producers would observe backpressure rather than enqueue unlimited work. Results would retain caller input ordinals and expose deterministic input-order aggregation even if individual completion order differed. Resource-sensitive serial ordering would be preserved where the provider contract required it.

The caller would establish per-item receipts before each item's dispatch, including when a bulk request shared one transport envelope. Cancellation would stop admitting new work and propagate OCE while leaving receipts available. Never-dispatched items, sent unknown items, rejected/pending/applied items and known failures would remain distinguishable. Already-completed outcomes would not disappear when a different item failed.

Provider bulk atomicity would be reported only when supported evidence proved it. Separate HTTP calls would not constitute a transaction; mixed-provider batches would never promise one. Partial outcomes would retain actual versions and effect evidence. Automatic replay of the entire batch after a lost response would be prohibited.

## Functional Sources And Verification Limits

- [Azure Set Secret](https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/set-secret/set-secret): version creation is not proof of CAS or idempotency.
- [Azure retry options](https://learn.microsoft.com/en-us/dotnet/api/azure.core.retryoptions.maxretries?view=azure-dotnet), [diagnostics options](https://learn.microsoft.com/en-us/dotnet/api/azure.core.diagnosticsoptions?view=azure-dotnet), [challenge verification](https://learn.microsoft.com/en-us/dotnet/api/azure.security.keyvault.secrets.secretclientoptions.disablechallengeresourceverification?view=azure-dotnet): candidate public controls requiring adapter tests.
- [Infisical Universal Auth](https://infisical.com/docs/documentation/platform/identities/universal-auth): periodic renewal and bootstrap constraints.
- [Infisical pagination](https://infisical.com/docs/api-reference/overview/pagination), [rate limits](https://infisical.com/docs/api-reference/overview/rate-limits), [references](https://infisical.com/docs/documentation/platform/secret-reference): collection, retry-timing and resolution limits.
- [Infisical approval workflows](https://infisical.com/docs/documentation/platform/secrets-mgmt/concepts/approval-workflows): approval does not itself establish application.

Links and inherited public functional observations do not verify the proposed runtime. The parent owns refreshed source evidence, including the precise import-create citation. No provider calls, tests, source/schema ingestion or implementation occur in this document task.
