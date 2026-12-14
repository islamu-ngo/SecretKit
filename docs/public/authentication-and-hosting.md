# Authentication and hosting

> **Audience:** .NET application developers, operators and AI coding assistants
> **Status:** Implemented Infisical authentication and optional hosting; in development, not ready for production
> **Owner:** SecretKit maintainers
> **Last verified:** 2026-10-25 against source and tests; no checks rerun
> **Source anchors:** [Token contract](../../src/SecretKit.Infisical/Authentication/InfisicalAuthentication.cs), [Universal Auth](../../src/SecretKit.Infisical/Authentication/InfisicalUniversalAuthentication.cs), [proof exchanges](../../src/SecretKit.Infisical/Authentication/InfisicalProofAuthentication.cs), [session](../../src/SecretKit.Infisical/Authentication/Renewal/InfisicalPeriodicTokenSession.cs), [maintenance](../../src/SecretKit.Extensions.Hosting.Infisical/Lifecycle/InfisicalAuthenticationMaintenance.cs)

Choose one host-authorized identity and supply its token source to the Infisical
client. Login, token handoff, renewal scheduling and recovery are explicit,
separate operations. Constructing a client, session or maintenance helper performs
no implicit login and starts no background worker.

`SecretKit.Extensions.Hosting.Infisical` is optional and independent of the configuration
adapter. It maintains one selected Infisical token session; it does not rotate
business secrets, activate application clients or implement application readiness.
For Azure credential composition, use the
[Azure provider guide](providers/azure-key-vault.md); administrative identities
remain separate in the [management guide](providers/management.md).

## Supply independently owned token copies

`IInfisicalTokenSource.GetTokenAsync(CancellationToken)` returns
`SecretOutcome<InfisicalAccessToken>`. A successful result owns disposable
`SecretMaterial` and optional `ExpiresAt`. The native client disposes that result
after use; it does not dispose the host's source or its original credentials.

The `InfisicalAccessToken` constructor **takes ownership of the material passed
to it**; it does not make a copy. Never return a wrapper around the source's only
buffer. This minimal source borrows host material and copies it for each request:

```csharp
using SecretKit.Core;
using SecretKit.Infisical;

sealed class SelectedTokenSource(
    SecretMaterial hostMaterial, DateTimeOffset? expiresAt) : IInfisicalTokenSource
{
    public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(
            new InfisicalAccessToken(hostMaterial.Copy(), expiresAt)));
    }
}
```

Keep `hostMaterial` alive until the client's accepted work has drained. This
example adds neither renewal nor persistence. A real source doing asynchronous
credential acquisition must propagate the supplied cancellation through that
work. Client calls additionally use the configured cooperative operation budget
covering token acquisition, send and response reads. Caller cancellation remains
independent. Infisical connection-backed operations reject a supplied expired token;
omitting expiry does not establish that a token remains valid at the service.

Use protected host injection, not credentials in arguments, committed settings
or logs. Explicit `Reveal()` and HTTP/JSON processing can create ordinary managed
strings; disposing protected buffers does not erase all process copies.

## Perform an explicit login exchange

### Universal Auth

Construct `InfisicalUniversalAuthentication` with a trusted origin, call
`CreateReceipt()` before the attempt, then
`LoginAsync(clientId, clientSecret, receipt, organizationSlug, cancellationToken)`.
Omit `organizationSlug` with `null`. A supplied slug must contain 1 to 64
characters, include a non-whitespace character and contain no control
characters. An invalid selection fails before login. The caller retains the
client secret. The disposable successful `InfisicalUniversalLogin` owns the
returned token.

This helper is for a deployment whose **finite** token policy the host has
independently verified. It does not discover that policy from the response.
The caller constructs `InfisicalUniversalAuthentication` with its trusted origin,
retains a receipt from that instance's `CreateReceipt()` before calling the
helper, and supplies a bounded cancellation token. The caller owns the
authentication object, receipt and `authorizedBootstrap`; cancellation cannot
hide the receipt inside a failed helper invocation.

```csharp
using SecretKit.Core;
using SecretKit.Infisical;

static async Task<InfisicalPeriodicTokenSession> LoginFiniteSessionAsync(
    InfisicalUniversalAuthentication authentication,
    InfisicalUniversalLoginReceipt receipt,
    string selectedClientId, SecretMaterial authorizedBootstrap,
    CancellationToken cancellationToken)
{
    var result = await authentication.LoginAsync(selectedClientId,
        authorizedBootstrap, receipt, cancellationToken: cancellationToken);
    if (!result.IsSuccess)
        throw new InvalidOperationException(
            $"Login requires a host decision: {result.Status}/{receipt.Evidence}.");

    using InfisicalUniversalLogin login = result.Value;
    var bound = login.BindLifetimeEvidence(new InfisicalTokenLifetimeEvidence
    {
        OriginalIssuedAt = login.RequestStartedAt,
        ExpiresAt = login.Token.ExpiresAt!.Value,
        Lifetime = InfisicalTokenLifetime.Finite,
        ReportedMaximumTtl = login.AccessTokenMaxTtl
    });
    return InfisicalPeriodicTokenSession.FromLogin(login, bound,
        renewBefore: TimeSpan.FromSeconds(10),
        requestTimeout: TimeSpan.FromSeconds(5));
}
```

The returned session is caller-owned and must be asynchronously disposed.
Check its `State` before admitting work: constructing a session does not prove
that lifetime evidence is usable. Disposing the login does not invalidate the
session's independent token copy. On cancellation or a failed outcome, inspect
the caller-held receipt before deciding recovery. The helper reports failed
outcomes but does not persist a durable receipt journal.

`RequestStartedAt` is the caller-observed request start, a conservative lower
bound for a fresh login, **not server issuance evidence**. Do not replace it with
a later handoff time. `Token.ExpiresAt` is based on reported positive `expiresIn`
from that request start. `AccessTokenMaxTtl` is reported metadata, not proof of
finite or periodic semantics.

### Host-supplied proofs

`InfisicalProofAuthentication` takes a disposable `InfisicalLoginProof` and a new
receipt from its own `CreateReceipt()`. The named factories are `AliCloud`, `Aws`,
`Azure`, `Gcp`, `Jwt`, `Kubernetes`, `Ldap`, `Oci`, `Oidc`, `Spiffe` and
`TlsCertificate`.

- Cloud signing and workload JWT acquisition belong to the host. AWS accepts
  host-signed request body/headers in native base64 representation; AliCloud and
  OCI take completed signed fields.
- `Spiffe` accepts JWT-SVID, not X.509-SVID. `TlsCertificate` selects identity
  only; the host presents the certificate through its controlled transport.
- Factory construction copies the supplied proof into bounded owned storage.
  Dispose the proof and successful `InfisicalProofLogin`; original host material
  stays host-owned.

For example, within an async method with `trustedOrigin`, `selectedIdentityId`,
`hostJwt` and a bounded `cancellationToken` supplied by the host:

```csharp
using var authentication = new InfisicalProofAuthentication(trustedOrigin);
using var proof = InfisicalLoginProof.Jwt(selectedIdentityId, hostJwt);
var receipt = authentication.CreateReceipt();
var result = await authentication.LoginAsync(proof, receipt, cancellationToken);
if (!result.IsSuccess)
    throw new InvalidOperationException(
        $"Proof exchange: {result.Status}/{receipt.Evidence}.");
using InfisicalProofLogin login = result.Value;
using var tokenCopy = new InfisicalAccessToken(
    login.Token.Material.Copy(), login.Token.ExpiresAt);
// Hand a source an independent copy, not login.Token itself.
```

Proof login exposes `Token`, `ExpiresIn` and `AccessTokenMaxTtl`; it has no
`BindLifetimeEvidence` handoff API. To maintain an externally supplied or
proof-derived token, use the origin/material session constructor only with
independently established original timing and lifetime policy. Do not invent
issuance evidence, decode a JWT to infer authority or reuse Universal's
login-bound evidence for a different token.

### Interactive operator tools

Operator tools such as ISLAMU Configurator's desktop and terminal clients use
the same explicit exchanges ([ADR-006](../internal/adr/ADR-006-configurator-provisioning-and-credential-sources.md)):

- **First path:** Universal Auth with a machine identity the operator's
  organization created for that tool. The host owns client-secret custody, for
  example in an OS keyring, and supplies it as `SecretMaterial` for each login.
- **Machine OIDC:** `InfisicalLoginProof.Oidc` exchanges a host-acquired proof
  for a machine identity. It does not establish delegation from a human user.
- **Deferred human delegation:** Infisical documents
  [OAuth applications](https://infisical.com/docs/documentation/platform/oauth-applications/overview).
  [Token exchange](https://infisical.com/docs/documentation/platform/oauth-applications/token-exchange)
  is a future organization-owned confidential-middleware integration, requiring
  a protected client secret, active organization OIDC SSO and prior user SSO
  sign-in. It carries the user's effective permissions within delegated-token
  limits, excludes administration mutations and issues no refresh token.
  [Authorization code](https://infisical.com/docs/documentation/platform/oauth-applications/authorization-code)
  currently offers only `secrets:read`; its documented client-secret requirement
  needs a separate custody decision even with PKCE. Never embed a confidential
  client secret in a desktop binary. Neither OAuth flow is implemented here.
- **Not supported:** reusing the Infisical CLI's own user session. It has no
  documented third-party contract.

SecretKit never launches the Infisical CLI or any other process.
These documentation facts were checked 2026-11-15; they do not establish
deployment availability or live conformance. Universal Auth remains the pilot.
Configurator's separate ADR has not been edited.

### Receipts, errors and network boundaries

Login receipts belong to the authentication instance and cannot replay a
dispatched attempt. `Evidence` distinguishes `NotDispatched`,
`PossiblyDispatched`, `Applied` and `Rejected`. Lost responses, malformed success
and post-dispatch cancellation can leave uncertainty even if a token was issued.
Cancellation propagates; retain the receipt rather than treating cancellation
as proof of no effect. No exchange performs automatic retries, fallback login
or principal discovery.

Both login paths require `accessToken`, `accessTokenMaxTTL`, `expiresIn` and
`tokenType` (`Bearer`). Bounded unrelated additive fields are ignored, not retained
or exported. Duplicate root members, including unknown members, invalid known
fields, conflicting lifetime evidence and over-budget responses do not publish
token material. Renewal uses the same envelope policy. Local credential and
qualification-input schemas retain their separate strict validation.
Provider error prose is not returned. These are the SDK's accepted wire subset,
not a claim of every server response shape.

### Own an explicitly opened runtime

`InfisicalRuntimeSession.OpenUniversalAsync` composes one explicit bootstrap,
token session and native client under immutable `InfisicalRuntimeOptions`.
Create and retain an `InfisicalRuntimeOpenAttempt` before calling it; its actual
`LoginReceipt` remains available after failure or cancellation. An attempt is
single-use, not a retry token. The runtime never retains bootstrap material for
re-login and never starts maintenance during construction or a read.

For fresh Universal Auth, choose the verified deployment policy. The SDK
measures lifetime from the start of that login request, so time spent preparing
options or waiting for the credential factory cannot shorten the maximum TTL.
Network time still consumes the returned lifetime. An expired reply can have
an `Applied` receipt and still require recovery. `HasValidOpeningPolicy()`
checks the policy locally, including a periodic ceiling. Opening checks it
again after a deferred factory returns.

`CreateFromToken` accepts an already supplied token with independently admitted
lifetime evidence and performs no exchange. Missing or unusable timing requires
recovery, not an invented expiry. Token-only consumers without that evidence
can keep the direct token-source/client path.

Token handoff does not require a Universal Auth `ClientId` or new bootstrap
input. Both direct and deferred bootstrap require this identity. Keep
`InfisicalTokenLifetimeEvidence.OriginalIssuedAt` with the supplied token.
Setting it to the handoff time could extend a finite lifetime incorrectly.

Select a project on `CreateScope`, `WithDefaultScope` or a native address.
The same identity may have grants in several projects. Resolve each keyed
client and scope under its own key. A reference created by a different
authority fails locally even when all coordinates match.

`IsAuthenticated` and a successful `EnsureAuthenticatedAsync` indicate local
usability at the instant checked. Ready, renewal due and an in-flight renewal
can all be usable. Expiry, recovery or a stopped child closes admission.
An expired session remains closed even if the clock moves back. Retain the
receipt, obtain fresh authorization and replace the runtime explicitly. A
new ensure after aggregate shutdown throws `ObjectDisposedException`.

The runtime owns its `Connection` and `TokenSession`. Treat both as borrowed.
Disposing the connection retires the runtime. Dispose the runtime after its
application work and any selected maintenance have stopped. Retirement closes
child admission together and retains one bounded result with eventual cleanup;
timeout does not imply forced termination of arbitrary callbacks or completed
cleanup. Borrowed transports, bootstrap inputs and prior material copies remain
with their original owners.

### Register without acquisition

`WithStartupAdmission()` authenticates the selected identity. The
[worker](../../samples/Worker/) and [web host](../../samples/AspNetCore/)
also require `SECRETKIT_KEY` and validate delivery under a startup deadline.
Failure aborts startup before work or HTTP traffic. Once serving, `/live`
reports process liveness and `/ready` also requires the successful read and
locally usable session. Neither endpoint contacts Infisical. Remote revocation
can remain invisible until the next provider operation. Close readiness on
observed loss and drain the old instance before retiring its dependencies.
Start a replacement only under fresh authority and repeat the delivery check.

In the conventional `Microsoft.Extensions.DependencyInjection` namespace,
`services.AddInfisicalRuntime(runtime)` registers an application-owned runtime
and its connection, reader, inventory, and concrete client views as borrowed
instances. The runtime can be deferred: registration and resolution of these
aliases do not access the token session, start login or reads, or transfer
disposal ownership.

**Migration:** borrowed registration no longer adds
`InfisicalPeriodicTokenSession` or `IInfisicalTokenSource` to DI. Consumers that
need token access should use their explicitly selected host-owned
`InfisicalRuntimeSession.TokenSession` after authentication. This remains
borrowed access; dispose the runtime, not the token session independently.
Registrations the host supplies for those interfaces or types are not changed.

`services.AddInfisicalAuthenticationMaintenance(runtime, shutdownTimeout)`
explicitly adds one container-owned helper as `IHostedService` and `IHealthCheck`.
Only actual host start starts scheduling. The helper accesses the selected
runtime's token session when resolved, so explicitly authenticate a deferred
runtime before resolving the helper (including through host startup or health
resolution). Registration itself does not authenticate. Identical owner/budget
registration is idempotent; conflicting owners or budgets reject. Host stop ends the selected
session generation; the application still disposes its aggregate after shutdown.
Use asynchronous disposal for a standalone provider that resolved the helper.
The package remains Infisical-specific and does not install application readiness.

SecretKit validates the relevant descriptors already present on the standard
`IServiceCollection` in one pass per registration call, before adding its
descriptors or invoking the owned options callback. Native DI, options, and
health framework registration and resolution still follow their own rules.
Unrelated unkeyed readers and inventories can coexist; a conflicting existing
registration under the same explicit key is rejected. This is not a reservation
against later host changes. Compose registrations serially, configure options
without mutating the collection from the callback, and avoid replacing or
appending conflicting aliases after registration.

Authentication/session constructors accept network options, optional
`TimeProvider`, and the shared `network.Transport` selection. SafeDefault uses
normal HTTPS trust, no redirects/cookies/propagation or ambient proxy; HTTP
requires explicit loopback development opt-in. Private issuers use
`SafeWithPrivateTrust(roots)` and retain hostname and chain checks. That
custom root policy skips certificate revocation checks. The host owns root
rotation and any stricter revocation or pinning policy. Explicit proxies
use `network.Proxy`. `HostControlled(clientOrHandler)` deliberately accepts
arbitrary host HTTP(S)/TLS/redirect/retry/diagnostic policy without enforcing
network guarantees inside it. Both modes keep a fixed origin without userinfo,
path beyond `/`, query or fragment. Borrowed clients/handlers remain unmodified
and host-owned; the old public injection overloads are removed.

Default and keyed Hosting registrations use the provider's pure
`InfisicalRuntimeOptions.ValidateForBootstrap` context checks. Explicit loopback
development HTTP and deliberate host-controlled HTTP follow the same admission
rules as direct runtime construction. Ordinary safe HTTP, decorated origins and
host-controlled transport combined with an SDK proxy reject before credential
acquisition. `ValidateForTokenHandoff` checks supplied-token context separately
without requiring a bootstrap client identity. Lifetime evidence and the
provider's effective authorization remain separate requirements.

## Opt-in read retry

`InfisicalHostingOptions.RetryReads` defaults to false. Enabling it selects
an isolated SDK pipeline. The validated single-secret read marks its body-free
GET explicitly for both portable and native reads. Inventory retains its own
request allowance. Authentication, renewal, mutation and credential issuance
remain excluded. The runtime owns the primary and drains accepted work before
retiring it. Host-supplied clients and handlers stay with their owner.

For a host-owned named client, register `AddSecretKitReadRetry()` once.
A second registration for that name in the same service collection throws.
Unmarked GET and HEAD requests now return the first outcome. If repeating a
specific observation is safe, set its intent before sending.

```csharp
using SecretKit.Core;
using SecretKit.Extensions.Hosting;

request.Options.Set(SecretKitHttpPipeline.OperationSemanticsKey, SecretOperationSemantics.ReadOnly);
```

Only a GET or HEAD without content qualifies. Even an empty body, malformed
operation or attempt metadata, or a caller-counted request prevents replay.
The policy permits one sequential retry on HTTP 408, 429, 500, 502, 503 or
504 and selected connection or prematurely ended response failures. It
disposes the intermediate response. Retry-After consumes the original
operation deadline. Cancellation, decoding failures and exhausted deadlines
stop recovery. The second observation can see a newer revision. Only the final
validated read reaches the caller, who owns its disposal.

The host controls the declaration. An incorrectly marked effectful GET can
repeat its effect. Avoid stacking policies. Other handlers and providers may
make additional attempts independently of this policy.

## Establish lifetime before renewal

`InfisicalTokenLifetimeEvidence` is a host assertion for the selected token and
deployment. Supply:

| Field | Required meaning |
| --- | --- |
| `OriginalIssuedAt` | Original timing, or an explicitly conservative lower bound; never a new handoff timestamp. |
| `ExpiresAt` | Current token expiry, including when handing off a previously renewed token. |
| `ReportedMaximumTtl` | The verified numeric maximum TTL reported by this deployment. Zero alone proves no periodic policy. |
| `Lifetime` | Explicit `Finite` or independently verified `Periodic`; `Unknown` cannot authorize renewal. |
| `Period` | Required for periodic semantics and greater than `renewBefore`; absent for finite semantics. |
| `AbsoluteLifetimeLimit` | Optional additional periodic ceiling; not accepted for finite semantics. |

Finite lifetime ends no later than `OriginalIssuedAt + ReportedMaximumTtl`.
Renewal and handoff never reset that ceiling. Periodic evidence must independently
establish the period; initial remaining lifetime cannot exceed it. Service-side
revocation and use limits remain authoritative; the session does not invent
remaining-use counts.

`login.BindLifetimeEvidence(evidence)` binds host policy to that exact Universal
login and checks matching expiry, maximum TTL and original timing no later than
`RequestStartedAt`. It does not verify the policy itself.
`InfisicalPeriodicTokenSession.FromLogin` requires the bound result and rejects
evidence from a different login.

Use the constructor for a host-supplied token or `FromLogin` for a login-bound
token. Both accept network options:

```csharp
// Token and lifetime facts come from an authorized host handoff.
await using var session = new InfisicalPeriodicTokenSession(
    trustedOrigin, hostTokenMaterial, verifiedLifetimeEvidence,
    renewBefore: TimeSpan.FromSeconds(30),
    requestTimeout: TimeSpan.FromSeconds(10));
// Or: InfisicalPeriodicTokenSession.FromLogin(login, boundEvidence, renewBefore, requestTimeout);
```

`renewBefore` must be positive and at most one day; `requestTimeout` must be
positive and at most one minute. `InfisicalNetworkOptions.ShutdownTimeout`
separately bounds native session drain and must be positive and at most one
minute. Invalid construction budgets throw; unknown/inconsistent lifetime,
expired input or a null input token starts `RecoveryRequired` without dispatch.
Null explicitly represents lost in-memory credentials, not a request to log in.

## Separate token reads, renewal and scheduling

`GetTokenAsync` checks cancellation and local deadlines and returns an independent
copy; it does not renew. A valid token inside its renewal window remains usable
in `RenewalDue`. Expiry or recovery-required returns a `SecretError` with code `RecoveryRequired`.
A stopped session rejects further use.

`RenewAsync(CancellationToken)` returns `SecretOutcome<InfisicalTokenRenewal>`
and explicitly starts or joins one shared renewal.
Cancelling one waiter does not cancel that operation or other waiters. The actual
request deadline is bounded by `requestTimeout` and remaining token lifetime;
session stop cancels the shared operation. Successful renewal publishes a new
owned token, leaving previously returned copies independently owned.

The attempt outcome is separate from session `State`. A 429 attempt is
`Throttled`, optionally carrying bounded retry advice and protected correlation,
while the session becomes `RecoveryRequired`. Malformed or uncertain dispatched
attempts are `Unknown`; they do not make the session usable. A later terminal
call returns `RecoveryRequired` without a new request or a reused request ID.
Concurrent waiters share the same outcome and successful receipt.

`InfisicalProofAuthentication.RevokeTokenAsync` returns
`SecretOutcome<InfisicalTokenRevocationReceipt>`. On success its value is the
same pre-created receipt. On failure/cancellation retain that original receipt;
do not look for a success value or infer that revocation had no effect.

`LastRenewal` exists before dispatch and can be retained as material-free evidence.
Its `Evidence` is `NotDispatched`, `PossiblyDispatched`, `Applied` or `Rejected`.
The native request posts an `accessToken` body to `/api/v1/auth/token/renew`.
Response metadata must match the established lifetime policy. Rejection,
malformed/ambiguous success, transport loss or deadline exhaustion requires
recovery, not replay. The automatic retry budget is **zero**, including 429 and
5xx responses.

## Start, observe health, stop and drain

For end-to-end verification from original packages, use the separate
[runtime-hardening profile](../internal/compatibility/runtime-hardening-profile.md).
It exercises complete generation publication, pinned old handles, renewal,
explicit recovery and bounded stop. Controlled installed records and explicitly
authorized native observations remain separate. A matching token shape,
declaration or prior report is not fresh login/policy proof.

Native client/session and helper shutdown publish one shared attempt before
running callbacks outside state locks. Notification, drain and cleanup share
one original injected-time budget. Reentrant or repeated stop/disposal does not
start another attempt or reset that budget. Caller cancellation only ends that
caller's wait. If host callbacks or transport work do not cooperate, timeout
does not mean successful drain: eventual cleanup remains retained and observed,
and late tokens cannot publish. Later cleanup cannot change the original timeout
to success. Callback fault messages and inner exceptions are not exposed.

`InfisicalAuthenticationMaintenance(session, shutdownTimeout)` implements
`IHostedService`, `IHealthCheck` and `IAsyncDisposable`. Its shutdown bound is
positive and at most one minute, separate from the session's native drain budget.
Use one helper per session lifecycle.

```csharp
using SecretKit.Extensions.Hosting.Infisical;
using Microsoft.Extensions.Diagnostics.HealthChecks;

await using var maintenance = new InfisicalAuthenticationMaintenance(
    session, shutdownTimeout: TimeSpan.FromSeconds(10));
await maintenance.StartAsync(startupCancellation);
HealthCheckResult health = await maintenance.CheckHealthAsync(
    new HealthCheckContext(), operationCancellation);
// The host admits, runs and drains application work separately.
await maintenance.StopAsync(shutdownCancellation);
```

Construction or ordinary DI registration starts nothing. Explicit `StartAsync`
starts scheduling at `session.RenewalDueAt`; it does not await application
admission or prove a remote read succeeds. Its token cancels startup admission to
the helper, not its entire running lifetime. Scheduling ends after a failed
renewal or terminal session state.
Its completion carries the attempt's closed failure reason and never exports
correlation or schedules another attempt from retry advice.

`CheckHealthAsync` performs no provider probe:

| Maintenance state | Health |
| --- | --- |
| `Ready` | Healthy |
| `RenewalDue`, `Renewing` | Degraded |
| `NotStarted`, `Expired`, `RecoveryRequired`, `Stopped` | Unhealthy |

This is authentication maintenance health, not database connectivity,
required-secret delivery or application readiness. A stopped helper cannot be
restarted.

Stop application intake and drain/cancel its work before ending its credential
generation. `StopAsync` stops scheduling, calls the session's `StopAsync`, and
cancels/drains in-flight renewal within the helper's timeout and caller
cancellation. A timeout/cancellation is observable, not a successful drain.
The helper does not dispose the host's session object, transport, original token
or returned copies. The host still disposes its session and clients after drain.
`DisposeAsync` invokes stop; the underlying session's stop/disposal is idempotent.

### DI ownership traps

For Generic Host integration, explicitly register the helper as `IHostedService`
so host startup invokes it. Registering only its concrete type does not schedule
maintenance. For an application-owned pre-created instance:

```csharp
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

services.AddSingleton<IHostedService>(maintenance);
// Build/start/stop the host explicitly; dispose maintenance/session in their
// enclosing application-owned scopes after host work drains.
```

The [worker's actual host composition](../../tests/PackageQualification/Infisical.WorkerDemo/WorkerDemoApplication.cs)
uses this instance-registration pattern. Supplied instances remain
application-owned. DI-created disposable services instead need container-managed
lifetimes; do not mix ownership models, create a second helper for the same
session, or let disposal order stop credentials before accepted work finishes.
Register the same helper with the application's health-check system if desired;
hosted-service registration alone does not expose a health endpoint. Await
required material before constructing/starting dependent services, as shown in
[configuration and runtime](configuration-and-runtime.md).

## Recovery is a new authorized handoff

An existing runtime keeps its selected identity when host options change.
Reconfiguration requires a deliberately constructed replacement runtime (or a
distinct keyed registration), its own references and separately accepted
application clients. Validate required delivery using that intended identity
before directing new work to it. Options validation checks context, not effective
provider permissions.

The [offline composition](../../samples/RuntimeConfiguration/BootstrapScenario.cs)
demonstrates this ownership sequence with synthetic readers: accept a new owner,
stop new acquisition from the old one, finish and release its held lease, then
await retirement. In a hosted application, also stop the old maintenance helper
and dispose its runtime after dependent work drains. An accepted client generation
can serve repeated application operations without secret reads; actual provider
operations still use their explicitly selected token/session and can be denied.

Expiry, lost in-memory tokens, unknown lifetime evidence, rejected renewal and
uncertain effects require an explicit host decision. Retain safe dispatch/status
evidence, stop/drain the old lifecycle, obtain newly authorized material for the
selected principal, construct a new session and rebuild its consumers.
A consumed bootstrap credential is not a recovery mechanism. There is no
bootstrap callback, implicit login, fallback identity, token persistence or
restart recovery in these packages.

The [offline authentication scenario](../../samples/RuntimeConfiguration/AuthenticationScenario.cs)
demonstrates explicit Universal login, lifetime binding, renewal, response-loss
recovery and separately authorized replacement under the same selected principal.
The installed [WorkerDemo](../../tests/PackageQualification/Infisical.WorkerDemo/README.md) awaits a
required read before building its host, opts into scheduled maintenance only with
`run --maintain`, and provides bounded work/renew/stop controls.
[WebDemo](../../tests/PackageQualification/Infisical.WebDemo/README.md) demonstrates separate
liveness/readiness and request-pinned application clients.

## Evidence and remaining qualification

The source anchors above and these tests define inspectable implementation
contracts; they are not new test-run results:

- [UniversalAuthenticationTests](../../tests/SecretKit.Infisical.Tests/Authentication/UniversalAuthenticationTests.cs):
  handoff retains timing/expiry after login disposal, rejects cross-wired
  evidence and cannot infer periodic policy from maximum TTL.
- [ProofAuthenticationTests](../../tests/SecretKit.Infisical.Tests/Authentication/ProofAuthenticationTests.cs):
  named routes/fields, reported expiry, bounded errors, uncertain malformed
  success, cancellation and no replay.
- [TokenMaintenanceTests](../../tests/SecretKit.Hosting.Tests/Infisical/Maintenance/TokenMaintenanceTests.cs):
  independent waiter cancellation, finite ceilings, explicit idle scheduling,
  response-loss recovery, stop cancellation, caller-copy/transport ownership
  and restart without a token.
- [WorkerDemoTests](../../tests/SecretKit.Demo.Tests/WorkerDemoTests.cs):
  admission before hosted work, explicit scheduling opt-in, unknown-outcome
  non-replay and bounded stop/drain through the actual process surface.

Controlled wire/process tests and injected time do not establish issuer/signature
acceptance, mTLS/proxy behavior, deployment identity/policy binding, native
wall-clock longevity, platform/AOT support or production readiness. Host-asserted
lifetime evidence remains an assertion, not independent server proof.
See [current preview](current-preview.md) for dated native observations and open
gates, and [demos and recovery](demos-and-recovery.md) for operator workflows.
