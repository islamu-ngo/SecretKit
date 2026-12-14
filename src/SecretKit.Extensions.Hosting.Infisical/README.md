# SecretKit.Extensions.Hosting.Infisical

Optional .NET hosting integration with explicit options, keyed runtime registrations,
startup admission and material-free health classifications. This development preview
preserves host-selected authority and requires separate live-provider qualification.
Install this package for dependency injection. It includes the provider, Core
and neutral Hosting. For a direct read use `SecretKit.Infisical` alone.

## Register a runtime

Integration fragment: `services` is the host's `IServiceCollection`; `runtimeOptions`
is an immutable `InfisicalRuntimeOptions` with explicit origin, identity and
verified lifetime policy. `loadBootstrapMaterialAsync` is a host-supplied
`Func<CancellationToken, ValueTask<SecretMaterial>>` returning fresh owned material.
Select the project, environment and folder only in the scope.

```csharp
using Microsoft.Extensions.DependencyInjection;

services.AddSecretKitInfisical(options =>
{
    options.Runtime = runtimeOptions;
    options.ClientSecret = loadBootstrapMaterialAsync;
})
.WithDefaultScope(projectId, environment, folder)
.WithStartupAdmission()
.WithHealthChecks();
```

Set `options.RetryReads = true` to allow one sequential retry on transient
failures of body-free single reads. The SDK marks these reads explicitly.
The second observation can return a newer revision. Only the final result
is used. The default is disabled. Login, renewal, mutations and caller-counted
inventory operations remain excluded. A provider's `Retry-After` delay consumes
the original deadline. Each registration uses its own named SDK pipeline with the selected
proxy and trust roots. It does not inherit application HTTP handlers or logging.
Arbitrary host clients/handlers remain borrowed and cannot be combined with
this option or an SDK proxy. Set `UseHttpClientFactory` to use the isolated
factory without retry. `AddSecretKitReadRetry()` can separately configure
a host's own named client once. Unmarked host GET/HEAD requests now return
their first outcome. Declare `SecretOperationSemantics.ReadOnly` through
`SecretKitHttpPipeline.OperationSemanticsKey` only for verified body-free
observations. The host remains responsible for its transport and declarations.

The registered runtime owns its factory pipeline. A shutdown timeout ends the
public wait; it does not dispose the primary under an unfinished read, login or
renewal. Actual cleanup releases that pipeline after all accepted work finishes.
Separately supplied clients and handlers remain borrowed.

`InfisicalHostingOptions` wraps the existing immutable provider options. Validation
rejects unusable configuration without including protected coordinates in diagnostics.
The bootstrap factory transfers ownership of its returned material and is consumed
once. Registration performs no network I/O. `WithStartupAdmission` uses the host's
starting lifecycle to authenticate before services start. Failures prevent startup.
Check your required key separately with a bounded read before accepting work.
Keep process liveness separate from readiness. A local authentication check
cannot detect an unobserved remote revocation.
Without admission, authentication is deferred to explicit `EnsureAuthenticatedAsync`
or reader use. Failed bootstrap does not silently replay or select another principal.

Use `AddKeyedSecretKitInfisical(serviceKey, configure)` for separate sessions and
default scopes. Resolve with the matching service key. `WithHealthChecks` is opt-in;
token health alone does not establish application readiness. Diagnostics expose
bounded classifications, not origins, keys, tokens or provider exception text.

This package is optional in the
[Infisical-first local adoption profile](https://github.com/islamu-ngo/SecretKit/blob/d465100b03841ac7e10f0dfa3d0df4374f464b61/docs/public/local-packages.md).
Lifecycle composition preserves explicit startup, selected-principal recovery
and the no-replay/no-implicit-login boundary. It does not create an application
readiness engine or fleet scheduler.

See [current support](https://github.com/islamu-ngo/SecretKit/blob/d465100b03841ac7e10f0dfa3d0df4374f464b61/docs/public/provider-support.md) for current
offline evidence and the separate native renewal/entitlement limits.

This package references Core, neutral Hosting and the native Infisical provider
and uses the Microsoft.Extensions host and health contracts. It does not require the
configuration adapter. Merely constructing or registering a session/helper
starts no worker. A host must explicitly call `StartAsync`, or explicitly
register this helper as its hosted service so host startup calls it.

## Register an already opened runtime

With an application-owned `InfisicalRuntimeSession runtime` and an
`IServiceCollection services`, choose explicitly:

```csharp
using Microsoft.Extensions.DependencyInjection;

services.AddInfisicalRuntime(runtime);
// Optional: host startup may start this runtime's one dedicated maintenance helper.
services.AddInfisicalAuthenticationMaintenance(runtime, TimeSpan.FromSeconds(10));
```

Registration/resolution performs no login, read or worker startup. The runtime,
its `Connection`, native clients and reader/inventory views are borrowed
implementation instances. No token source or token session alias is registered.
The application retires the runtime after host shutdown. Identical repeat
registration is idempotent; another owner or maintenance budget conflicts.

Only the newly constructed helper is container-owned. It is exposed through
`IHostedService` and a named `HealthCheckService` registration; endpoints still choose
their own checks and readiness policy. Explicit helper stop ends this dedicated
session generation, even though aggregate disposal remains application-owned.
Asynchronously dispose a standalone service provider that resolved maintenance.
Token health does not establish downstream application readiness.

Owned registrations use `secretkit-infisical` for the unkeyed options and check.
Keyed registrations append a registration-order ordinal, never the service key.

## Advanced direct helper ownership

```csharp
using SecretKit.Core;
using SecretKit.Infisical;
using SecretKit.Extensions.Hosting.Infisical;

// These inputs come from the host's authorized token handoff and verified
// deployment/identity facts, not inferred defaults or a login performed here.
await using var session = new InfisicalPeriodicTokenSession(
    trustedOrigin, hostTokenMaterial, verifiedLifetimeEvidence,
    renewBefore: TimeSpan.FromSeconds(30),
    requestTimeout: TimeSpan.FromSeconds(10));
await using var maintenance = new InfisicalAuthenticationMaintenance(
    session, shutdownTimeout: TimeSpan.FromSeconds(10));

// The host passes session as IInfisicalTokenSource to its native read client.
await maintenance.StartAsync(hostStartupCancellation);
// ... host work; maintenance.CheckHealthAsync exposes material-free health ...
await maintenance.StopAsync(hostShutdownCancellation);
```

`InfisicalTokenLifetimeEvidence` is an explicit host assertion for the selected
token and deployment. Supply original issue time, current expiry, the verified
numeric maximum TTL returned by this deployment and either finite semantics or
an independently verified periodic period. Unknown or inconsistent metadata
returns recovery-required before dispatch. An optional absolute lifetime limit
can restrict a periodic token. Finite lifetime is always bounded by original
issue time plus maximum TTL; renewals never reset that ceiling. Previously
renewed periodic tokens can be supplied with their original issue time and
current expiry. Token-use limits and external revocation are still enforced by
the service; the session does not invent remaining-use counts.

The native session copies the input material. Each `GetTokenAsync` result owns
another independent copy. The caller retains its original material and any
supplied transport. Network options default to `InfisicalTransportOptions.SafeDefault`:
normal TLS, no redirects/cookies/propagation or ambient proxy. Explicit proxies
and `SafeWithPrivateTrust(roots)` retain normal hostname/chain checks. Select
`HostControlled(clientOrHandler)` to deliberately retain arbitrary host
HTTP(S)/TLS/routing/retry/instrumentation policy, without SDK network enforcement
inside it. Borrowed resources are unchanged and host-owned. Safe HTTP requires
explicit loopback-only development opt-in. There are no arbitrary HTTP commands,
automatic credential creation or hidden identity chains.

Hosting applies the provider's pure `InfisicalRuntimeOptions.ValidateForBootstrap`
checks before startup: origin, explicit transport selection, identity, context and
budgets follow the same rules as direct runtime construction. The opted-in loopback
and host-controlled HTTP choices above therefore work in default and keyed
registrations. Ordinary safe HTTP and host-controlled transport combined with an
SDK proxy remain invalid. Validation acquires no credentials and performs no I/O.
Supplied-token runtime handoff uses the separate `ValidateForTokenHandoff` context
checks; neither check establishes provider authority or token lifetime evidence.

Renewal sends `POST /api/v1/auth/token/renew` with an `accessToken` JSON body.
It requires `accessToken`, `tokenType: Bearer`, numeric `expiresIn` and numeric
`accessTokenMaxTTL` in the response. Responses have byte/depth budgets; requests
have token/body limits and an injected-time deadline no later than current
expiry. Clearable owned buffers are cleared; HTTP/parsers and explicit exports
can still create managed copies that cannot be erased.

Concurrent demand shares one renewal. Cancelling one waiter does not cancel
that shared operation. `LastRenewal` is established before dispatch and retains
possibly-dispatched evidence after transport loss/cancellation. No safe replay
is admitted by the registry or public docs, so the automatic retry budget is
**zero**, including 429, 5xx and lost responses. Recovery is required instead of
replaying an unknown side effect. This package is not a retry/relogin scheduler.

`StopAsync` ends the helper's session credential generation, cancels/drains its
in-flight renewal within the configured bound and stops scheduling. Share one
helper per session lifecycle. It does not dispose the host's session object,
transport, original token or returned copies. The host disposes its session.
Stop/disposal share one original injected-time deadline and one latched outcome.
Cancellation ends only that caller's wait. External callbacks run outside state
locks; blocked callbacks cannot be forcibly killed. A timeout means admission
stopped but notification/drain/cleanup did not finish within the budget.
Cleanup remains retained and observed until cooperation permits it; later cleanup
does not convert the original timeout into success or reset a repeated stop's
budget. Callback failures have fixed diagnostics without callback prose/inner
exceptions. Late renewal material is disposed rather than published.
Expiry, rejected or ambiguous renewal, unknown metadata
and process restart after losing a token require a new explicitly authorized
token/session. A null input token explicitly represents a restart with lost
in-memory material and reports recovery-required without dispatch. A consumed
bootstrap credential cannot be reused by this package;
there is no bootstrap callback, token persistence or automatic recovery.

For an explicit fresh Universal Auth login, call
`login.BindLifetimeEvidence(verifiedEvidence)` and construct
`InfisicalPeriodicTokenSession.FromLogin(login, boundEvidence, renewBefore, requestTimeout)`.
The bound handoff rejects evidence associated with another login and preserves
the original expiry and timing. `RequestStartedAt` is a conservative
caller-observed lower bound for a fresh login, not server issuance evidence.
It must never become a later handoff timestamp or proof of periodic policy.
The session owns a copy, so disposing the login does not invalidate it.
A still-valid token already inside its renewal window starts RenewalDue.

The RuntimeConfiguration sample demonstrates explicit startup, renewal,
uncertain-response recovery and separately authorized replacement under the
same selected principal. No automatic recovery callback is installed.

The package-only [Generic Host worker](https://github.com/islamu-ngo/SecretKit/tree/d465100b03841ac7e10f0dfa3d0df4374f464b61/tests/PackageQualification/Infisical.WorkerDemo/)
awaits a required selected read before constructing/starting its actual host,
registers pre-created application-owned instances, and opts into this helper
only with `run --maintain`. Its worker performs selected reads, exposes bounded
stdin work/renew/stop controls, and drains work before stopping maintenance and
disposing owned resources. Fixed output categories replace default exception
logging. The application's Generic Host dependency stays app-only.
Controlled scheduled-renewal/response-loss/stop tests and injected-time tests
are offline evidence; supplied lifetime metadata remains explicitly host-asserted,
not genuine issuance or live longevity qualification.

## Completed lifecycle diagnostics

The optional BCL `ActivitySource` and `Meter` are both named
`SecretKit.Extensions.Hosting`. Registration, resolution and health queries
produce no Hosting activity or measurement and start no worker. Instrument
creation is lazy, after an explicitly requested operation has completed.

`hosting.operation` activities, the `hosting.operations` counter and the
`hosting.duration` histogram (seconds) use only these dimensions:

- `operation`: `Admission`, `AdmissionStop`, `MaintenanceStart`, `Maintenance`,
  or `MaintenanceStop`.
- `outcome` and `reason`: bounded outcome and detail labels derived from the error code (and any observed rejection-detail overflow).
- `termination`: `Completed`, `CallerCanceled`, `ShutdownCanceled`,
  `DeadlineExceeded`, `DependencyCanceled`, or `Faulted`.
- `state`: `Unknown`, `NotStarted`, `Started`, `Authenticated`,
  `RecoveryRequired`, `Expired`, or `Stopped`.

`Completed` describes ordinary settlement, including a rejected admission; it
does not mean success. State describes the local lifecycle observation, not
downstream readiness. No service key, identity, coordinate, material, payload,
exception text, generation identifier or provider-dispatch claim is emitted.
Maintenance retains the public renewal result without inventing a reason hidden
by that native API. Per-renewal timing and dispatch evidence remain native
provider observations.

`Maintenance` measures the tracked worker's lifetime, including scheduled waits,
and exports when that worker settles. It is not a per-renewal latency metric.
The worker releases its completion before listeners can synchronously join
stop. When shutdown is already underway, the worker waits for the existing
bounded stop result before exporting; that wait holds no worker ownership.
`MaintenanceStop` describes the single owned shutdown. An independently canceled
stop waiter also emits its own `CallerCanceled` observation without canceling
cleanup or replacing the original stop result.

Admission diagnostics use the host-registered `TimeProvider` when present,
otherwise the frozen runtime clock (system time by default). An admission failure
remains the startup error unless retirement is the only fatal failure.
Credential teardown starts in the stopped phase after hosted services
have drained; failed admission and abrupt disposal join the same retirement.
Maintenance uses the selected
session's clock. Each interval captures its caller's opaque trace/span IDs and
sampling flags at entry, and fixes its end and duration before its listeners.
Both activity and histogram use the same duration, with Activity's minimum
representation of one `TimeSpan` tick (100 ns) for zero/subtick intervals.
This diagnostic floor does not alter deadlines or lifetime policy.

These are completion-time exports: earlier HTTP/provider activities are not
children of a later-created Hosting activity. Copied context contains no baggage
or tracestate, and ambient activity is restored after export. Sampling, activity
and measurement failures cannot replace lifecycle outcomes or take ownership of
borrowed material or transports. Diagnostic clock failures can omit observations.
Arbitrary listeners can still block their invoking thread; there is no listener
return-time guarantee. Host-added fields and independent host instrumentation
remain the host's responsibility.

Focused local verification (from the repository root):

```sh
dotnet run --project tests/SecretKit.Hosting.Tests/SecretKit.Hosting.Tests.csproj \
  --configuration Release -- --minimum-expected-tests 28
dotnet pack src/SecretKit.Extensions.Hosting.Infisical/SecretKit.Extensions.Hosting.Infisical.csproj \
  --configuration Release --no-build --output artifacts/packages
```

Sources checked on 2026-10-09:

- [Renewal interface](https://infisical.com/docs/api-reference/endpoints/universal-auth/renew-access-token)
- [Periodic Universal Auth semantics](https://infisical.com/docs/documentation/platform/identities/universal-auth)
- [Creation-bound finite Token Auth maximum TTL](https://infisical.com/docs/documentation/platform/identities/token-auth)
- Independent local registry: `infisical.post.v1.auth.token.renew`,
  profiles `wire-facts-0400` / `wire-facts-0347`.

Local tests do not prove hosted/self-hosted server version, edition, permissions,
provider clock behavior, actual token-use limits or live periodic conformance.
Those remain live gates. Solution graph, central versions and operation-ledger
integration belong to the lead and are not modified by this package.
