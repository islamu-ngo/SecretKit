# Security and resource ownership

> **Audience:** Application developers, operators, and security reviewers
> **Status:** Implemented library boundaries and consumer responsibilities
> **Owner:** SecretKit maintainers
> **Last verified:** 2026-11-21 against linked source and runtime contracts
> **SQL lifecycle update:** 2026-11-06, controlled ownership, cancellation and transport verification
> **Source anchors:** [security policy](../../SECURITY.md), [runtime contracts](../internal/RUNTIME_CONTRACTS.md), [Core](core-api.md)

Use this guide when deciding who owns credentials, material, transport and
application activation. **In development. Not ready for production.** These
mechanisms do not constitute certification or establish a deployment's policy.

## Trust boundaries

```text
Host-selected credential -> selected provider client -> provider response
                                                    -> owned SecretRead
                                                    -> explicit application use
                                                    -> optional plaintext export
```

The host chooses the provider origin, identity, allowed coordinates and
application tenant binding. The provider enforces its remote permissions.
SecretKit checks the selected operation's admitted response and scope; it does
not infer the application's authorization policy.

| Boundary | Library behavior | Host responsibility |
| --- | --- | --- |
| Identity | Uses explicitly supplied credentials/token sources | Inject least-privilege runtime identities; select administration separately |
| Scope | Binds references to client instances and checks returned coordinates | Authorize tenant-to-project/vault/environment/path mappings |
| Networking | Safe mode preserves TLS and restricts SDK networking; explicit host-controlled mode borrows the chosen pipeline | Choose the mode and own DNS, proxy/trust policy, external instrumentation and deployment reachability |
| Secret lifetime | Owns disposable character buffers and independent read copies | Dispose reads and manage any copies made by consumers |
| Configuration | Explicitly exports strings and publishes local generations | Precedence, debug views, options, reload scheduling and client activation |
| Mutations | Preserves caller-held dispatch evidence without automatic replay | Authorization, durable reconciliation, approvals and cleanup decisions |
| Application health | Exposes bounded operation/maintenance evidence | Readiness, freshness, downstream verification and replica policy |

## Ownership and disposal order

| Object | Owner and disposal |
| --- | --- |
| `SecretRead` / `InfisicalSecretRead` | Caller disposes each successful result; material belongs to the read |
| `SecretMaterial.Copy()` / `InfisicalAccessToken` returned by a source | Recipient owns and disposes the independent copy |
| `InfisicalConnection` | Owns its default transport and shared drain; asynchronously dispose after accepted work settles |
| Secret, inventory, import and policy views | Borrow the connection; do not dispose its transport |
| `InfisicalDynamicClient` / `InfisicalRotationClient` | `DisposeAsync` closes only that view's work; it does not dispose the borrowed connection or siblings |
| Dynamic lease / copied database credentials | Caller disposes every buffer owner independently; remote lifecycle is shared within the creating client |
| Supplied token source / credential / transport | Host owns it; client disposal does not transfer ownership |
| `SecretSnapshotLoader` | Application owns it; dispose after stopping collection/acquisition |
| `SecretSnapshotHandle` | Each logical operation owns its acquired handle |
| Read copied from a snapshot handle | Caller owns it independently of the handle |
| `InfisicalPeriodicTokenSession` | Host owns it, including after maintenance stops |
| `InfisicalAuthenticationMaintenance` | Host owns its explicit start/stop/disposal lifecycle |

Stop accepting new work, cancel/drain owned operations, stop maintenance, then
dispose dependent clients and credential owners. An acquired snapshot handle
keeps old material storage alive across replacement; a consumer-owned client
lease similarly needs explicit retirement. Do not dispose a shared downstream
client while requests still use it.

Native read/dynamic clients, sessions and maintenance share one shutdown attempt
and its original deadline per instance. External callbacks run outside state
locks. Timeout and callback failure do not abandon owned cleanup or imply
successful drain; cleanup continues when cooperation permits it. Arbitrary host
callbacks cannot be killed. Repeated stop/disposal retains the original bounded
outcome, even after eventual cleanup; canceled waiters do not cancel that cleanup.
Rotation shutdown similarly shares one bounded result. It rejects new work and
signals pre-dispatch acquisition without canceling already-reserved requests.
Reserved operations keep their caller/deadline budget and receipt evidence.
`Dispose()` schedules this work without synchronously waiting on host callbacks;
`DisposeAsync()` can time out while eventual cleanup remains pending.

Dynamic aliases share only scalar lifecycle and parent-definition state, never
credential buffers in a global registry. Exact-reference receipt authority stays
separate from shared revocation. Reads cannot restore uncertain/revoked state;
definition deletion invalidates governed child exports and stale handles after
rename fail before credentials. Independent copies and already-exported strings
retain their separate ownership. These are client-local controls, not remote
database-session revocation or cross-process synchronization.

Use [configuration and runtime](configuration-and-runtime.md) for generation
lifetimes and [authentication and hosting](authentication-and-hosting.md) for
session shutdown. Package-only worker/web examples show application-owned
ordering rather than a library-wide readiness policy.

## Plaintext is an explicit boundary

`SecretMaterial.Reveal()` creates a managed string. `ExportCharacters()` creates
an independent array that the caller must clear. Configuration export, JSON
parsers, HTTP headers, database connection strings and downstream libraries may
also create copies.

**Important current-preview memory reality:** In the current implementation,
`SecretMaterial` provides **logical ownership, disposal state gating, redaction
from default formatting/JSON serialization, and explicit reveal boundaries** — not
zero-string GC immunity or enclave memory secrecy:

- [`SecretMaterial`](../../src/SecretKit.Core/Material/SecretMaterial.cs) stores
  canonical UTF-8 bytes in a Pinned Object Heap array. `Use` and `UseUtf8` take
  independent stack snapshots of up to 256 elements or ordinary arrays for larger
  values, invoke callbacks outside the disposal gate, and clear snapshots in
  `finally`. No shared array pool holds these snapshots. Pinning prevents
  relocation of these owned arrays; it does not protect caller inputs,
  stack/register copies, transport buffers or dumps.
- Infisical material converters decode into clearable ownership. Authorization
  headers and explicit string exports remain managed-string boundaries; SDK
  disposal cannot erase copies retained by the HTTP stack or host instrumentation.
- [Azure read](../../src/SecretKit.AzureKeyVault/Secrets/AzureSecretReader.cs) and [write](../../src/SecretKit.AzureKeyVault/Secrets/AzureSecretWriter.cs) operations
  wrap Azure's `SecretClient`, whose `KeyVaultSecret.Value` (`string`) and
  `SetSecretAsync` (`string`) signatures require immutable `System.String`
  values on both reads and writes.

SDK disposal clears only storage it owns. It cannot erase pre-existing strings,
GC-relocated copies, exported values, old options, process dumps, debugger
captures or host logs. Default SDK formatting/serialization omits protected
material and coordinates; that protection does not carry over to strings or
arbitrary host serializers.

### Target memory model after architecture-quality remediation

The remediation (Phase 7, D16) moves `SecretMaterial` toward byte buffers
(`byte[]` / `ReadOnlyMemory<byte>`) that are zeroized via
`CryptographicOperations.ZeroMemory` on dispose, pinned where feasible, with a
documented maximum size (default 1 MiB) and no `SecureString`. Constant-time
comparison (`CryptographicOperations.FixedTimeEquals`), `RandomNumberGenerator`
only, AEAD with unique nonces and redaction verified by tests become
build-breaking conventions. Managed strings at `Reveal()` and configuration
export, and wire-edge strings required by provider SDKs (Infisical JSON decode,
Azure `SecretClient`), remain unavoidable copies whose lifetime the host owns;
these are documented as boundaries, not erased by the SDK.

For explicit `IConfiguration` export:

1. Map only the required consumer keys to destination keys.
2. Keep exported roots, options and downstream fields within an owned lifecycle.
3. Use the SDK's redacted debug summary rather than a standard configuration dump.
4. Review logging, exception enrichment, telemetry and crash capture in the host.

Do not return raw provider bodies, token material or secret values from health
checks, error pages or issue reports.

Failure `CorrelationId` is protected metadata, even when its syntax is valid.
`SecretCorrelationId.Reveal()` deliberately creates an ordinary caller-held
string. Decide who may see it before exporting it to support systems. Outcomes
exclude the property from JSON; fixed formatting, bounded exceptions and SDK
diagnostics do not export it. Failure conversion preserves the protected object,
not a logged copy. Provider messages and details are never retained in outcomes.

`FromText` rejects malformed UTF-16 eagerly with a sanitized argument error.
`FromUtf8` validates and copies encoded bytes without an intermediate string;
`GetUtf8ByteCount` and `TryCopyUtf8To` permit caller-owned encoded buffers.
The caller still owns clearing exports. Encoding failures are sanitized fixed
argument errors without rejected byte/character properties or inner exceptions.

## Transport and cancellation

All Infisical entrypoints select networking through
`InfisicalNetworkOptions.Transport`. Omission selects
`InfisicalTransportOptions.SafeDefault`: HTTPS, normal TLS validation, no
redirects/cookies/activity propagation, no ambient proxy and no SDK replay.
Safe development HTTP requires explicit loopback-only opt-in. Select a proxy
with `network.Proxy`; use `SafeWithPrivateTrust(roots)` for private issuers.
Private trust copies public certificate data, uses only those roots and retains
hostname, validity and usage checks. Revocation uses the normal
`SocketsHttpHandler` default (no revocation lookup); it is not a revocation claim.

`HostControlled(httpClient)` or `HostControlled(handler)` is a separate,
explicit choice. It accepts arbitrary fixed HTTP(S) origins and host policies,
including deliberate TLS relaxation, redirects, cookies, retries or diagnostics.
The SDK does not certify or restrict behavior inside that pipeline. Proxy
configuration alongside this choice is rejected; configure the host pipeline
itself. Both modes retain typed authority/reference checks, parsing budgets and
receipt evidence. A receipt records SDK handoff, not the host's network attempts.

Create Infisical runtime receipts through `connection.CreateReceipt(target)` and
Azure receipts through `client.CreateReceipt(target)`. Keep them before awaiting
the operation. Only the owning adapter's private issuer can advance the evidence;
a caller-created issuer or a different connection/client cannot settle
that receipt. Management wrappers additionally bind their native request and
authority. These are local misuse protections, not remote authorization,
cryptographic attestations or isolation from hostile code in the same process.
Azure consumes its attempt reservation even if pre-dispatch cancellation leaves
`NotDispatched` evidence. Infisical prepared single mutations permit an explicit
retry before dispatch; native bulk receipts consume their invocation separately.
After dispatch uncertainty, none of these contracts authorizes replay.

Supplied clients/handlers remain host-owned. The SDK does not change a borrowed
client's base address, timeout or default headers. Requests use the selected
absolute origin independently. Keep host configuration stable while in use.
SDK-owned connections are reused with a two-minute pooled connection lifetime;
host-controlled pipelines retain their own pooling and DNS policy. SDK controls
do not suppress runtime EventSource, profilers, dumps or host instrumentation.

Azure notification webhook destinations additionally require public HTTPS on
the default port. Literal loopback, unspecified, private, link-local and multicast
addresses are rejected, including IPv4-mapped IPv6 forms. This is destination
syntax admission, not DNS-rebinding protection. Operators retain responsibility
for trusted destination names, DNS resolution and network egress enforcement.

Native operations have independent encoded body budgets: `MaximumRequestBytes`
defaults to 1 MiB (1 KiB-16 MiB), separate from `MaximumResponseBytes`.
`OperationTimeout` defaults to 30 seconds and must be positive and at most one
minute. The cooperative operation budget covers credential acquisition through
response consumption. Smaller semantic token/proof limits still apply.
Supply caller cancellation for request/shutdown authority; when observable
together, caller cancellation takes precedence over a configured deadline.

A budget cannot forcibly terminate a borrowed token source or host pipeline.
Late results are rejected, and owned work must settle before safe cleanup.
Payload budgets count encoded body bytes, not HTTP headers or total heap use.
An unresolved dispatched mutation remains unknown with its original receipt;
timeouts are not proof that no effect occurred. Borrowed `HttpClient.Timeout`
remains host policy rather than SDK-proven deadline evidence.

Construction and DI registration do not perform credential acquisition or
validate live access. See
[operational limits](operations-and-compatibility.md) for exact budgets and
provider-specific controls.

## Separate observation, effect and activation

- Inventory is metadata, not permission to read a value.
- Administrator visibility is not runtime delivery.
- A successful read is not downstream authentication.
- An approval submission is not an applied change.
- An applied mutation is not application client activation.
- A local generation/reload is not a remote transaction or fleet convergence.
- Token metadata supplied by a host is not independently observed principal or
  policy binding.

Preserve those distinctions in readiness checks and operator interfaces.
After an uncertain mutation, use its native reconciliation path under explicit
authority; never substitute an administrator or replay the write silently.

## Hosting observation ownership

The optional `SecretKit.Extensions.Hosting` activity source and meter describe
explicit admission, maintenance start, tracked worker completion and stop.
Registration, resolution and health queries remain inert. The `Maintenance`
interval includes scheduled waits; it is not provider request latency.
`Authenticated` is local authentication evidence, never downstream readiness.

Only closed operation, outcome, reason, termination and local lifecycle-state
labels accompany the numeric measurements. Keys, principals, URLs, request/result
values, exception text and generation identifiers are excluded. The Hosting
schema makes no provider-dispatch claim. Provider outcomes hidden by a public
native API are not inferred from lifecycle state.

Completed intervals retain only opaque parent trace/span IDs and sampling flags,
without copied baggage or tracestate. End time and duration are fixed before
listeners; activity and histogram share a 100 ns minimum representation for
zero/subtick work. That floor does not change operational clocks, deadlines or
token lifetime policy. Earlier provider/HTTP spans are not children of the
later-created Hosting span.

The tracked worker and stop completion are released before their corresponding
callbacks. A canceled stop waiter does not cancel owned cleanup, and eventual
cleanup cannot overwrite a latched shutdown timeout. Observer failures preserve
these outcomes and borrowed-resource ownership, but arbitrary callbacks cannot
be forcibly stopped. Host-authored activity fields and independent telemetry
remain outside the SDK-authored field guarantee. See the
[Hosting package guide](../../src/SecretKit.Extensions.Hosting.Infisical/README.md)
for exact source, instrument and category names.

Reentrancy guarantees cover the emitting operation's ownership. A synchronous
provider listener still runs inside its enclosing caller: for example, a
Configuration collection may be awaiting that provider read. Do not synchronously
join disposal of that enclosing coordinator from the provider callback. Join it
from the host's post-completion path instead. Package independence does not
install a shared observer queue or defer callbacks beyond arbitrary outer owners.

## Deployment evaluation

Before relying on an integration, establish the selected package bytes and
version, provider deployment/API family/edition, intended identities, denied and
cross-scope behavior, operation deadlines, material disposal, redacted
diagnostics, and owned recovery/cleanup. Test the application's own activation,
staleness and downstream behavior separately.

The [support reference](provider-support.md) and [current preview](current-preview.md)
identify existing evidence and open gates. No checklist here upgrades that
evidence to production readiness.

## Report vulnerabilities privately

Follow [SECURITY.md](../../SECURITY.md). Supply a sanitized description and
affected package/version without credentials or material. Ordinary SDK failures
follow [troubleshooting](troubleshooting.md) and the contribution workflow.
