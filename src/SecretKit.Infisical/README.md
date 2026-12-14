# SecretKit.Infisical

Install **SecretKit.Infisical** for a .NET 10 application that reads secrets.
It brings in SecretKit.Core. Add SecretKit.Extensions.Hosting.Infisical only
for host integration or SecretKit.Extensions.Configuration for configuration
export. Neither is required for a console application.

This unpublished development preview has controlled offline tests. The proposed
Infisical Free scope covers finite Universal Auth, direct raw reads, native
revision evidence, direct inventory, create and value update. Live qualification
is pending. Other callable families, including periodic sessions, imports,
approval workflows, rotations and dynamic secrets, are experimental.

## Read one key

Create a .NET 10 console project with implicit usings enabled. Keep the
[verified local bundle](https://github.com/islamu-ngo/SecretKit/blob/d465100b03841ac7e10f0dfa3d0df4374f464b61/docs/public/local-packages.md)
intact next to your project directory as `bundle`. Add the following reference
inside an ItemGroup in the project file. Replace VERSION with the exact
bundle version, keeping the brackets.

```xml
<PackageReference Include="SecretKit.Infisical" Version="[VERSION]" />
```

Replace Program.cs with the example below. Run these commands from the new
project directory using a fresh package cache. The in-memory handler uses
synthetic data. The last command demonstrates denial after successful login.

```sh
dotnet restore --configfile ../bundle/NuGet.Config --packages ../example-cache
dotnet run --no-restore
dotnet run --no-build -- --denied
```

<!-- secretkit-console -->
```csharp
using System.Net;
using SecretKit.Core;
using SecretKit.Infisical;

using var wire = new OfflineHandler(args.Contains("--denied"));
using var bootstrap = SecretMaterial.FromText("offline-only");
var options = new InfisicalRuntimeOptions
{
    Origin = new Uri("https://example.invalid"),
    ClientId = "demo-app",
    Lifetime = InfisicalTokenLifetime.Finite,
    Network = new() { Transport = InfisicalTransportOptions.HostControlled(wire) }
};
var attempt = new InfisicalRuntimeOpenAttempt();
var opened = await InfisicalRuntimeSession.OpenUniversalAsync(options, bootstrap, attempt);
if (!opened.IsSuccess) return 1;
await using var runtime = opened.Value;
var scope = runtime.Connection.CreateScope("demo", "dev", "/");
var result = await scope.ReadAsync("API_KEY");
if (!result.IsSuccess) return 2;
using var read = result.Value;
if (!read.Material.Use(static value => !value.IsEmpty)) return 3;
Console.WriteLine("Required secret available.");
return 0;

sealed class OfflineHandler(bool denied) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (request.Method == HttpMethod.Get && denied)
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden));
        string payload = request.Method == HttpMethod.Post
            ? """{"accessToken":"demo","tokenType":"Bearer","expiresIn":300,"accessTokenMaxTTL":300}"""
            : """
              {"secret":{"id":"example","_id":"example","workspace":"demo","environment":"dev","secretPath":"/",
               "type":"shared","secretKey":"API_KEY","secretValue":"synthetic",
               "secretComment":"","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z",
               "secretValueHidden":false,"version":1}}
              """;
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(payload, System.Text.Encoding.UTF8, "application/json")
        });
    }
}
```

Exit codes 1, 2 and 3 indicate failed login, failed read and empty material.
Success prints only a fixed message. For real use remove the handler and the
`Network` override to retain the SDK's default TLS checks. Supply an authorized
origin, identity, protected bootstrap material and independently verified
lifetime policy. Select the project at the scope, pass your cancellation token
to both calls and consume material inside the callback. Never retry an
uncertain login automatically.

A resource 404 remains `Unknown` / `NotFoundOrInaccessible`. Use
`GetSecretAsync` when any failed outcome should throw.
`InspectAsync` remains metadata-only. A scope fixes coordinates;
it does not grant additional permissions or select another identity.

Use `PrepareCreate` or `PrepareUpdateValue` on the native client to retain one
receipt across explicitly attempted execution. Overlapping executions are rejected;
possible dispatch blocks replay. No helper turns an uncertain write into a safe retry.
Login TTL properties use `TimeSpan` (`ExpiresIn` and `AccessTokenMaxTtl`). Native
dynamic profiles are in `SecretKit.Infisical.Dynamic`.

## Explicit runtime ownership

`InfisicalRuntimeSession.OpenUniversalAsync` accepts immutable runtime options,
caller-owned bootstrap material and a caller-created single-use
`InfisicalRuntimeOpenAttempt`. Retain the attempt: its actual `LoginReceipt`
survives failure or cancellation and never grants automatic retry authority.
Opening uses the login request start as the conservative issuance bound.
Supply original issuance evidence separately only for an existing token.
`TokenSession.ReportedMaximumTtl` exposes the bound report for comparison with
independent evidence. It does not prove remote expiry or periodic renewal.

`CreateFromToken` copies caller-held token material using independently admitted
lifetime evidence, with no authentication dispatch or bootstrap `ClientId`.
Missing/unusable timing returns `RecoveryRequired`; token-only clients without
such evidence can retain the direct token-source/client path.

The aggregate owns its `Connection` and `TokenSession`. Borrow both from the
runtime and dispose the runtime. `StopAsync` shares the original `Network.ShutdownTimeout` result,
starts both child retirements before awaiting either, and retains eventual cleanup
after timeout. Borrowed transports and independent material copies remain
host-owned. No bootstrap is retained, no relogin or maintenance starts implicitly.

Hosting's optional registration borrows this already opened owner. See
[authentication and hosting](https://github.com/islamu-ngo/SecretKit/blob/d465100b03841ac7e10f0dfa3d0df4374f464b61/docs/public/authentication-and-hosting.md).

The immediate priority is [Infisical-first local-package readiness](https://github.com/islamu-ngo/SecretKit/blob/d465100b03841ac7e10f0dfa3d0df4374f464b61/docs/public/local-packages.md):
selected reads, native revision/provenance, explicit authentication lifetime,
selected mutations and reusable .NET composition. Qualified native revision
reads are implemented and offline-tested; local-profile evidence remains
separate from deployment qualification.
Azure, management and every native family below are not prerequisites for that
local goal. No Event-specific models or compatibility interfaces are introduced.

## Experimental native families

Bulk mutations now require `InfisicalBulkReceipt(client, target, inputs,
operation, mode)`, constructed before awaiting. Its ordered immutable `Items`
snapshots survive failed outcomes and cancellation. One envelope handoff marks
all included items PossiblyDispatched; only supported rows refine them.
Contradictory later rows never erase earlier known observations. Pending
approval is not Applied, and an empty collection is not AllApplied.
The receipt binds client/target/method/mode/nonmaterial selectors, stores no
values or value hashes, and cannot be replayed after admission. See
[bulk evidence](https://github.com/islamu-ngo/SecretKit/blob/d465100b03841ac7e10f0dfa3d0df4374f464b61/docs/internal/NATIVE_VALIDATION_BULK.md).

This is an implemented, offline-exercised subset, not full Infisical support
or remote conformance. All 163 selected Runtime operations use internal generated
request factories and source-generated response metadata. The managed transport
retains authority, dispatch receipts, cancellation and bounded response ownership.
Runtime depends on Core without an external request-builder or serialization
package. Metadata observations distinguish missing evidence from contradictory
scope; mutation acknowledgements distinguish applied effects from approval.

[Current support](https://github.com/islamu-ngo/SecretKit/blob/d465100b03841ac7e10f0dfa3d0df4374f464b61/docs/public/provider-support.md) separates current
offline evidence from the dated native narratives and historical counts below.

## R6 authentication and definition inputs

Universal login exposes `RequestStartedAt` as a conservative caller-observed
bound, not a server issuance timestamp. `BindLifetimeEvidence` binds independently
verified host policy to the exact login. `InfisicalPeriodicTokenSession.FromLogin`
rejects cross-wired evidence, retains expiry/original timing and
owns an independent material copy. Disposing the login cannot invalidate the
session; handoff and renewal never reset a finite lifetime ceiling.
See the RuntimeConfiguration authentication example for explicit same-principal
startup, renewal and authorized replacement after uncertainty.

`InfisicalUniversalAuthentication` performs one explicit native login exchange
using caller-selected client ID and protected client secret. A caller-held
single-use receipt preserves post-dispatch uncertainty; no login loop, principal
discovery or replay occurs. Returned token material is independently owned.
Positive reported `expiresIn` determines its observed expiry, not an invented
finite periodic ceiling. The management package separately exposes 18
Universal/Token Auth configuration and credential-administration routes. This
is a subset of the 78 admitted authentication rows and 13 strategies.

`InfisicalProofAuthentication` also performs explicit AliCloud, AWS, Azure, GCP,
JWT, Kubernetes, LDAP, OCI, OIDC, SPIFFE JWT-SVID and TLS-certificate login
exchanges. Construct a named disposable `InfisicalLoginProof` from host-supplied
proofs and retain a new single-use login receipt. The SDK does not acquire or sign
cloud credentials, discover workload tokens or choose a fallback principal.
TLS certificate presentation belongs to the host-owned controlled transport.
Returned token expiry follows reported `expiresIn`; `accessTokenMaxTTL` remains
metadata rather than an inferred expiry ceiling.

Login and token-renewal responses require `accessToken`, `accessTokenMaxTTL`,
`expiresIn` and `tokenType` with their exact types and lifetime rules. Unrelated
root metadata is ignored within the response byte/depth limits and is never
retained in a login or session. Duplicate root members, including unknown names,
remain invalid. Local credentials and qualification inputs retain their own
strict input contracts.

These exchanges have 50 focused offline tests, with 262 native regression tests
passing at delivery. External issuer/signature acceptance, actual mTLS chain and
proxy behavior, deployment floors and permission/edition conformance remain
unverified. Inputs use a 128 KiB copied body budget, bounded text/proof fields
and no control characters; this is a local input subset, not the entire vendor
string domain. Configuration administration is exposed separately by the
management package. `CreateRevocationReceipt` and `RevokeTokenAsync` explicitly
revoke a host-selected token through the shared native route, without a token
source or replay. Returned provider prose is not exported. Acknowledgement is
not a separate proof that the token is unusable. Sixteen revocation cases and
278 native protocol regressions pass. Owned v0.166.3 loopback conformance separately
verifies explicit Universal actors and Token Auth runtime permissions, one finite
renewal, and fresh-read denial after token-management and shared revocation.
The shared-route observation uses the renewed credential, not an inferred
token-management metadata flag. A separate native policy case verifies that
Universal period=60 overrides configured TTL=10/max=20: the credential reports
expiresIn=60/max=0, renews and reads successfully. Ordinary period=0 reports
expiresIn=10/max=20. Explicit idle scheduling, original finite ceilings and
bounded cancellation/drain are separately verified with deterministic host tests,
not native wall-clock longevity. A separate actual process-recovery case verifies
native one-use bootstrap consumption, a new process without material reporting
RecoveryRequired, and recovery only with a separately administrator-authorized
replacement. Credentials are not persisted or retried.
Renewal already uses the explicit host-started `InfisicalPeriodicTokenSession`.

Renewal and revocation return typed `SecretOutcome<InfisicalTokenRenewal>` and
`SecretOutcome<InfisicalTokenRevocationReceipt>` attempts. Successful values reuse
their existing receipts. Failed renewal keeps session `State` recovery-required
even when attempt status is Throttled with timing advice. Retain `LastRenewal`
or the pre-created revocation receipt across failure/cancellation. Failure
correlation requires explicit disclosure; no automatic retry is authorized.

The 28 dynamic definition profiles now include established optional gateway,
password, AWS policy/group/tag, Elasticsearch CA, Mongo null port/CA,
Kubernetes authentication/SSL, Couchbase bucket, Milvus privilege, SSH algorithm,
Tailscale and OAuth parameter inputs. Typed disposable options copy protected
values. Omission, supported explicit null, false and permitted empty variants
remain distinct. Definition-input tests do not prove credential acquisition,
renewal, revocation or downstream effects. Complete non-SQL/Kubernetes credential
result schemas remain unresolved; fixed-expiry Kubernetes JWTs and SSH
certificates cannot be treated as revoked merely because a lease is deleted.

## Authority and ownership

### Qualified raw reads

`ReadNativeAsync(reference, cancellationToken)` returns an independently owned
`InfisicalSecretRead`. Dispose it after using `Material`. Its opaque `Revision`
compares the trusted origin, project/environment/folder namespace, returned
resource `id` and positive integral version. Equality survives a new client
instance; deletion/recreation changes resource identity even at version 1.
Equal revisions never make authority-bound references interchangeable.

Only `InfisicalResolution.Raw` with `IncludeImports=false` is qualified.
Expansion/imports can change delivered material without changing the selected
resource version; use the common `ReadAsync` for those explicit provider modes,
without interpreting its numeric observation as a qualified resolved revision.

Native qualification requires returned `workspace`, `environment`, `secretPath`,
`type`, `secretKey`, `id` and positive `version`, plus explicit material visibility.
Missing/malformed required evidence is Unknown, contradictory scope/key evidence
is Invalid, and hidden material is Denied. There is no `_id` fallback or request
coordinate substitution. Common and native reads share one request/parser and
acquire one material owner per call. Common reads reject returned coordinate
contradictions but do not promise complete native identity evidence.

Inventory remains value-free metadata. Returned foreign scope and duplicate
names are rejected rather than relabeled as complete selected-folder evidence.
Raw parser strings and explicit exports remain ordinary managed plaintext.

### Host-owned networking and deadlines

All native clients, login and renewal use `InfisicalNetworkOptions.Transport`.
Omission selects `InfisicalTransportOptions.SafeDefault`. For private trust use
`SafeWithPrivateTrust(roots)`; the SDK copies public certificate data and retains
hostname, validity and chain checks. Roots replace system issuer trust, without
changing the handler's default no-revocation-lookup policy. An explicit
`network.Proxy` selects routing; otherwise safe mode disables ambient proxies.

Select `HostControlled(httpClient)` or `HostControlled(handler)` to deliberately
use a host pipeline, including HTTP, custom TLS, redirects, retries, cookies or
instrumentation. These networking decisions are not SDK-enforced in that mode.
Supplied resources stay host-owned and unmodified; dispose `InfisicalConnection`
to release only its created wrappers. Dynamic and rotation clients borrow that
connection and have independently disposable operation scopes. Typed authority, response budgets and
receipts remain enforced in both modes. The old public injection overloads are
removed rather than retained as aliases.
Rotation disposal atomically closes admission with dispatch reservation.
`DisposeAsync()` closes the view and awaits its work within `ShutdownTimeout`;
it never closes a sibling view or the borrowed connection. A timeout ends the wait,
while cleanup still waits for active work. New uncancelled calls throw
`ObjectDisposedException`; already-cancelled callers retain cancellation
precedence. Earlier calls losing reservation return `Invalid` before dispatch.
Reserved work retains its caller/deadline budget and receipt evidence.

Dynamic lease aliases within one client share canonical expiry, renewal and
revocation state. Parent definition deletion invalidates governed child exports;
ambiguous deletion/rename blocks use, and stale name-addressed handles fail
before credentials after a local rename. Receipts remain bound to the exact
reference passed to the operation. Each wrapper/copy owns its own buffers;
disposing one does not revoke remotely or erase an exported string.
See [SQL credential ownership](https://github.com/islamu-ngo/SecretKit/blob/d465100b03841ac7e10f0dfa3d0df4374f464b61/docs/public/database-credentials.md).

`OperationTimeout` defaults to 30 seconds and accepts positive durations up to
one minute. It covers credential acquisition, request construction, send, parse
and publication. `MaximumRequestBytes` independently defaults to 1 MiB and accepts
1 KiB through 16 MiB; `MaximumResponseBytes` has the same independent range.
These limits count encoded body bytes, not headers or process memory. Smaller
token/proof limits still apply. Renewal uses the earliest operation, renewal
request and actual-expiry deadline.

Caller cancellation takes precedence and propagates without provider text.
An SDK deadline yields bounded failure evidence; unresolved mutations retain
their actual receipts and are never replayed. Late unpublished material is
disposed. Cancellation is cooperative: synchronous serialization, arbitrary token
sources and host pipelines cannot be forcibly stopped, and owned cleanup must
settle before return. A borrowed `HttpClient.Timeout` remains host policy, not
proof of the SDK deadline. No read retry, IPv4 override, implicit login or mutation replay is added. Default transports
reuse connections with a two-minute pooled lifetime; host-controlled pipelines
retain their own DNS/pooling/proxy policy. Do not combine host-controlled
selection with `network.Proxy`.

Failed outcomes preserve their closed `Reason` through common/native reads and
native projections. Read responses may carry `RetryAfter` for throttling or
unavailability; 429/503 delta/date advice is clamped to 0–24 hours using the
selected clock. Advice schedules no work and grants no mutation replay authority.

Opt-in BCL listeners can observe the `SecretKit.Infisical` ActivitySource and
Meter (`infisical.operations`, `infisical.duration`). SDK tags are limited to
`operation`, `outcome`, `reason`, `dispatch` and `termination`, all closed categories.
Termination distinguishes completed, caller/shutdown/dependency cancellation,
deadline and fault. Capture retains only opaque parent trace/span IDs and flags,
without baggage or tracestate. Completed spans use the captured start and monotonic
elapsed time; the histogram records the same duration in seconds. Both use a
100 ns minimum for zero/subtick work, without changing operational deadlines.
Failure of optional diagnostic clock capture/completion omits that record; it
cannot replace results, cancellation or cleanup. Operational clocks retain
their own failure semantics.
Emission follows classification and owned cleanup, outside state locks. The
interval ends before listener work, and completion spans cannot parent earlier
HTTP spans. Throwing or reentrant listeners cannot change outcomes or receipts;
the ambient activity is restored. No exporters, logging configuration, queues
or arbitrary diagnostic payloads are installed. A nonreturning host listener can
block its invoking thread; this is not a hard return-time or global redaction
guarantee for host-controlled networking.

Bind every native address to the client's `SecretAuthority` through a
`SecretReference`. Native mutations also require an independently supplied
`InfisicalNativeAuthority` and a receipt from `connection.CreateReceipt(target)`. The authority
selects host-owned administrative credentials and a project, optionally restricted
to one environment and folder. It does not grant server permissions. Native writes
never substitute the client's runtime token source. Reads use that explicitly
selected client identity; use a separate client for administrative inspection.

IDs, names, paths, constraint expressions, values and approval handles have
redacted formatting and controlled serialization. Reveal material deliberately
and dispose results from `ReadImportedSecretsAsync`. Its `Groups` retain returned
group boundaries/order; `Items` concatenates them without choosing a winner.
Input material is copied before token/network awaits and remains caller-owned.
JSON/parser/plaintext managed strings can survive until GC; buffer disposal cannot
erase them or host-owned diagnostics.

Request and response byte budgets independently use `MaximumRequestBytes` and
`MaximumResponseBytes` (1 KiB to 16 MiB each). Lists accept 1 to 1,000 retained items and report truncation through
`IsComplete`. Imported groups are additionally capped at 1,000. Folder/secret
bulk inputs are capped at 128 with duplicate-correlation rejection. Lists are not
transactional snapshots. Mutations are never retried or replayed; cancellation
propagates, and the caller retains dispatch evidence when the response is lost.
Malformed, ambiguous, oversized or mismatched responses cannot mark receipts
applied. Batch subsets leave missing rows uncertain, not failed or rolled back.

## Exact operation status

The historical research snapshot is
[`docs/internal/providers/infisical-operations.json`](https://github.com/islamu-ngo/SecretKit/blob/d465100b03841ac7e10f0dfa3d0df4374f464b61/docs/internal/providers/infisical-operations.json),
observed 2026-10-09, method/path snapshot
`ae441902d9e0c8a32c4032ea0ef71422cd4aa681ced65dc9ee62c511018b8183`.
It is `ContractResearchOnly`, not current admission. The current retained
inventory is [infisical.json](https://github.com/islamu-ngo/SecretKit/blob/d465100b03841ac7e10f0dfa3d0df4374f464b61/docs/internal/releases/admission/infisical.json).
The table exhaustively maps the 44 historical Phase 5 routes, not all researched routes.
Every row below is implemented as a typed, bounded native subset with offline
wire-seam tests; **none is live verified or claimed fully supported**.
Project/identity/role/grant administration belongs to separate management work.

| Method | Admitted route | Native method |
| --- | --- | --- |
| POST | `/api/v1/projects/{projectId}/environments` | `CreateEnvironmentAsync` |
| GET | `/api/v1/projects/{projectId}/environments/{envId}` | `GetEnvironmentAsync`, ID selector |
| DELETE | `/api/v1/projects/{projectId}/environments/{id}` | `DeleteEnvironmentAsync`, explicit hard-delete flag |
| PATCH | `/api/v1/projects/{projectId}/environments/{id}` | `UpdateEnvironmentAsync` |
| POST | `/api/v1/projects/{projectId}/environments/{id}/restore` | `RestoreEnvironmentAsync` |
| GET | `/api/v1/projects/{projectId}/environments/slug/{envSlug}` | `GetEnvironmentAsync`, slug selector |
| GET | `/api/v1/projects/{projectId}/tags` | `ListTagsAsync` |
| POST | `/api/v1/projects/{projectId}/tags` | `CreateTagAsync` |
| DELETE | `/api/v1/projects/{projectId}/tags/{tagId}` | `DeleteTagAsync` |
| GET | `/api/v1/projects/{projectId}/tags/{tagId}` | `GetTagAsync`, ID selector |
| PATCH | `/api/v1/projects/{projectId}/tags/{tagId}` | `UpdateTagAsync` |
| GET | `/api/v1/projects/{projectId}/tags/slug/{tagSlug}` | `GetTagAsync`, slug selector |
| GET | `/api/v2/folders` | `ListFoldersAsync` |
| POST | `/api/v2/folders` | `CreateFolderAsync` |
| PATCH | `/api/v2/folders/{folderId}` | `UpdateFolderAsync` |
| DELETE | `/api/v2/folders/{folderIdOrName}` | `DeleteFolderAsync`, ID or name, explicit force-delete flag |
| GET | `/api/v2/folders/{id}` | `GetFolderAsync` |
| PATCH | `/api/v2/folders/batch` | `UpdateFoldersAsync` |
| POST | `/api/v2/folders/move` | `MoveFolderAsync` |
| GET | `/api/v2/secret-imports` | `ListImportsAsync` |
| POST | `/api/v2/secret-imports` | `CreateImportAsync` |
| DELETE | `/api/v2/secret-imports/{secretImportId}` | `DeleteImportAsync` |
| GET | `/api/v2/secret-imports/{secretImportId}` | `GetImportAsync` |
| PATCH | `/api/v2/secret-imports/{secretImportId}` | `UpdateImportAsync` |
| GET | `/api/v2/secret-imports/secrets` | `ReadImportedSecretsAsync` |
| DELETE | `/api/v4/secrets/batch` | `DeleteSecretsAsync` |
| PATCH | `/api/v4/secrets/batch` | `UpdateSecretsAsync` |
| POST | `/api/v4/secrets/batch` | `CreateSecretsAsync` |
| GET | `/api/v1/secret-validation-rules` | `ListValidationRulesAsync`, all kinds |
| GET | `/api/v1/secret-validation-rules/static-secrets` | `ListValidationRulesAsync`, static kind |
| POST | `/api/v1/secret-validation-rules/static-secrets` | `CreateValidationRuleAsync`, static kind |
| DELETE | `/api/v1/secret-validation-rules/static-secrets/{ruleId}` | `DeleteValidationRuleAsync`, static kind |
| GET | `/api/v1/secret-validation-rules/static-secrets/{ruleId}` | `GetValidationRuleAsync`, static kind |
| PATCH | `/api/v1/secret-validation-rules/static-secrets/{ruleId}` | `UpdateValidationRuleAsync`, static kind |
| GET | `/api/v1/secret-validation-rules/dynamic-secrets` | `ListValidationRulesAsync`, dynamic kind |
| POST | `/api/v1/secret-validation-rules/dynamic-secrets` | `CreateValidationRuleAsync`, dynamic kind |
| DELETE | `/api/v1/secret-validation-rules/dynamic-secrets/{ruleId}` | `DeleteValidationRuleAsync`, dynamic kind |
| GET | `/api/v1/secret-validation-rules/dynamic-secrets/{ruleId}` | `GetValidationRuleAsync`, dynamic kind |
| PATCH | `/api/v1/secret-validation-rules/dynamic-secrets/{ruleId}` | `UpdateValidationRuleAsync`, dynamic kind |
| GET | `/api/v1/secret-validation-rules/secret-rotations` | `ListValidationRulesAsync`, rotation kind |
| POST | `/api/v1/secret-validation-rules/secret-rotations` | `CreateValidationRuleAsync`, rotation kind |
| DELETE | `/api/v1/secret-validation-rules/secret-rotations/{ruleId}` | `DeleteValidationRuleAsync`, rotation kind |
| GET | `/api/v1/secret-validation-rules/secret-rotations/{ruleId}` | `GetValidationRuleAsync`, rotation kind |
| PATCH | `/api/v1/secret-validation-rules/secret-rotations/{ruleId}` | `UpdateValidationRuleAsync`, rotation kind |

Folder addresses require the known environment ID, allowing responses with only
`envId` to be checked without inventing environment lookup. Folder batches use one
project/environment/parent scope; multi-environment batching is not exposed.
Moves require the explicit authority to cover both source and destination scopes.
Import addresses require the known destination folder ID. Create responses do not
echo a cross-project source ID; it remains unobserved unless returned by a later
documented observation. Name comparisons are ordinal; no case normalization is
invented.

Bulk addresses additionally accept a known destination folder ID; without it an
approval response cannot be safely correlated and remains unknown.
Secret creation/update bulk operations expose shared secrets; native deletion
also accepts the published personal type. Update modes are `Ignore`, `Upsert` and
`FailOnNotFound`, not atomic preconditions. Per-row path overrides outside the
selected folder are unavailable (`Unsupported`) because responses do not expose
row paths for safe correlation. No cross-folder transaction or rollback is
inferred. Optional published metadata maps contain strings only, not arbitrary
JSON. Approval conflict payloads and untyped response alternatives are not
exported or treated as applied results.

Validation policies preserve absent versus explicit-null patch fields. Static key
and value constraints remain distinct from dynamic/rotation password constraints
and their published provider choices. Constraint regexes are sent to the provider,
not run locally. The registry's unspecified aggregate item node was resolved using
the official documentation's static/dynamic/rotation `type` alternatives; no raw
JSON result or executable endpoint gateway is exposed.

## Import effects and fresh delivery

An applied import receipt proves **configuration mutation**, not replication or
downstream application. `InfisicalImport` separately reports `IsReplication`,
`ReplicationReportedSuccessful`, protected uninterpreted `ReplicationStatus` and
`LastReplicated`. `InfisicalBulkObservation` separately reports actual selected
destination rows applied, pending approval or uncertain. These observations are
not automatically correlated to an import or promoted into downstream completeness.

`ObserveImportEffectsAsync` performs a new import observation and a new read using
the explicitly supplied intended `InfisicalSecretClient` and matching destination
reference. Both clients must select the same fixed origin. Inspection visibility
and delivery have independent statuses.
Administrative success cannot replace an intended identity's denial or absence.
An intended successful read proves only that selected value/version was returned,
not that every import, replica, application or policy has converged.

The v2 import observation does not expose a destination approval or application
status. `ReplicationReportedSuccessful` reports only what the provider said
about replication; neither that flag nor successful delivery proves that a
destination approval was required, merged, or applied. Native bulk responses
can supply separate approval or matching secret-row evidence, but that evidence
is not automatically correlated to an import.

References are resolved by the provider's v4 API only, through the existing
explicit `InfisicalResolution`/`IncludeImports` selection. Local secrets override
imports; duplicate imported names use the provider's bottom-most-import rule.
Relative reference resolution and cross-project sharing/grants stay server-owned.
SecretKit does not recursively fetch source references, locally emulate grants,
or infer a deployment's resolution policy.

## Evidence and external gates

`OrganizationTests`, `ImportEffectTests` and `ReferenceBoundaryTests` use the actual
managed HTTP seam with stateful fixtures, generated nonproduction material and
bounded event barriers. They cover current routes, response scope checks, applied
and conflict receipts, partial batches, approval responses, cancellation before
and after dispatch, lost responses without replay, budgets, serialization and fresh
intended denial despite administrative success. They are not a provider emulator
conformance claim.

Verified offline on 2026-10-09: locked restore and the Release native test-project
build exited 0. Exact TUnit class filters with positive minimum counts passed
`OrganizationTests` 8/8, `ImportEffectTests` 17/17 and `ReferenceBoundaryTests` 8/8
(33/33 total). Scoped source/test whitespace verification exited 0.
The integrated native suite subsequently passed all 128 tests after the rotation
request-builder and zero-body fixture corrections. This includes the organization,
import and reference tests; it remains historical offline subset evidence. That
44-method route audit preceded the complete generated Runtime rollout.

No live provider origin, disposable project/environment coordinates, intended/admin
credentials or edition entitlements were supplied. Exact permissions, cross-project
toggle/grants, deployment floor, blind-index uniqueness availability, provider regex
semantics, destination approval and replication completion remain external gates.
No live mutation, dependency, generated client, publication or commit is included.

Official factual sources consulted in addition to the independently authored registry:

- [Import creation/replication and approval behavior](https://infisical.com/docs/api-reference/endpoints/secret-imports/create)
- [Import response fields](https://infisical.com/docs/api-reference/endpoints/secret-imports/list)
- [Reference/import precedence and sharing](https://infisical.com/docs/documentation/platform/secret-reference)
- [Aggregate validation alternatives](https://infisical.com/docs/api-reference/endpoints/secret-validation-rules/list)
- [Folder creation fields](https://infisical.com/docs/api-reference/endpoints/folders/create)
- [Folder identity observation](https://infisical.com/docs/api-reference/endpoints/folders/get-by-id)

Generated request construction follows the
[checked contract selection and generator workflow](https://github.com/islamu-ngo/SecretKit/blob/d465100b03841ac7e10f0dfa3d0df4374f464b61/eng/openapi/README.md).
The owning generator preserves declared source schemas while operation-local
projections retain the evidence contracts described here.
`Internal/NativeWireBindings.cs`, `Internal/InfisicalDispatch.cs` and
`InfisicalConnection.cs` retain the controlled dispatch and lifetime boundary; public
modules keep their protected inputs and response observations. Dynamic profile
implementations are grouped under `Dynamic/Profiles/` by responsibility.

Named-secret reads, authentication, organization, imports, validation, static and
bulk writes, dynamic definitions and leases, and rotations use internal generated
request builders and typed JSON metadata. Named reads require a complete
success envelope; an incomplete one does not release material. The documented
bounded-additions policy for authentication still applies. The credential,
transport, deadline and dispatch receipt remain with their existing owners.
These success paths deserialize incrementally under the response byte
limit. Structural validation includes skipped authentication metadata and
escaped-equivalent duplicate names. An early typed failure still settles the
bounded response before classification; malformed structure and overflow cannot
be hidden by that earlier failure. Converted material stays owned by the parse
scope until publication, and every retained value is disposed on failure.
Custom converters can read ahead through a wrapped value within the response cap;
this is not a constant-memory guarantee. Completed mutation acknowledgements may
refine receipt evidence before publication cancellation is rethrown. Bulk parsing
validates the enclosing response before preserving a valid prefix of row evidence;
a later invalid row never authorizes that row or erases earlier supported evidence.
SDK-safe transport supplies a streaming response. An explicitly host-controlled
pipeline may buffer inside its handler or custom content before exposing a
stream; the SDK's byte limit cannot bound those host allocations.
Neither schema validation nor an installed offline test establishes native
identity, import precedence or a folder watermark.

Static mutation, bulk, dynamic, import, organization and validation request bodies serialize directly through
`Utf8JsonWriter` and `SecretMaterial.Use` without reflection serialization or
`RequiresUnreferencedCode` / `RequiresDynamicCode` annotations. The package builds
with `IsAotCompatible` enabled; analyzer-clean builds do not substitute for testing a
downstream self-contained trimmed or Native AOT application binary.

Only public interface facts were used; implementation and tests were independently
authored. No Infisical vendor source or implementation structure was reused.
