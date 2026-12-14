# SecretKit threat model

> Owner: SecretKit security maintainers
> Scope: development SDK, reviewed against source and controlled offline tests on 2026-12-12

A host gives this in-process library credentials and the power to read or change
remote state. The highest-impact failures are disclosing reusable credentials,
acting with the wrong authority and repeating a write after losing its response.
Treat the controls below as scoped to the linked implementations. The
[runtime adoption contract](RUNTIME_ADOPTION_SECURITY.md) distinguishes offline
observations from provider qualification. Neither establishes release authority.
Report discrepancies through the [private security channel](../../SECURITY.md).

## Assets, entry points and trust boundaries

| Flow | Assets and inputs crossing the boundary | Trust decision |
| --- | --- | --- |
| Host → client or session | Origin, clock, bootstrap material, token source, credential, trust roots, proxy and optional transport | The host selects these trusted dependencies. Treat references, caller-supplied settings and operation arguments as untrusted. Bind before using a credential. |
| Runtime or administrator → adapter | Protected project, environment, folder, vault, name, version and operation scope | Use the selected client instance. A matching name, role label or visible inventory row confers no authority. The provider makes the permission decision. |
| Adapter → HTTP stack → provider → parser | Authorization headers, proofs, request bytes, secrets, pagination, status, challenges and response bodies | Check destination and budgets on SDK-owned paths. Treat even authenticated responses as untrusted input. A host-supplied pipeline can observe, redirect or replay traffic. |
| Issuer → caller → dispatch → observation | Receipt ownership, target, progress and terminal evidence | Give the caller evidence before awaiting supported mutations. Distinguish handoff, provider acknowledgement and independent observation of the effect. |
| Provider → owned value → application | Credential copies, secret bytes, lease expiry, revision and optional configuration strings | Dispose owned material. The application validates and activates a generation, retires old clients and controls plaintext copies. |
| SDK → listeners and host sinks | Operation categories, timing and ambient trace context | Treat callbacks as arbitrary host code. Keep protected data out of SDK fields. Host instrumentation, storage, forwarding and retention require separate review. |
| Specification or dependency → build → consumer | Reviewed inputs, generated wire types, package graph, archives and provenance | Review input changes and generated output together. Verify the actual installed package graph. Release owners separately authorize signing and distribution. |

The trusted base includes the host process, OS, runtime, clock, chosen credential
implementation and provider for its own policy and effects. A compromised process
can inspect memory or change callbacks. Provider compromise, host isolation and
downstream persistence require controls outside this SDK.

## STRIDE review

The [Microsoft STRIDE categories](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats)
organize the following failure cases. Tests exercise deterministic fixtures. A
passing fixture establishes only its named behavior.

| Threat and consequence | Control and offline evidence | Remaining responsibility |
| --- | --- | --- |
| **Spoofing** — substitute a principal or destination and receive its bearer token | [Explicit session selection](../../src/SecretKit.Infisical/Authentication/InfisicalRuntimeSession.cs), [origin policy](../../src/Shared/SecretKit.Http.Internal/OriginPolicy.cs) and [Azure vault admission](../../src/SecretKit.AzureKeyVault/Secrets/AzureKeyVaultClient.cs). See [session](../../tests/SecretKit.Infisical.Tests/Authentication/Sessions/RuntimeSessionTests.cs) and [transport tests](../../tests/SecretKit.Infisical.Tests/Transport/TransportPolicyTests.cs). | Host pins the intended identity in its credential implementation and controls trust and egress. Provider must verify the actor. |
| **Tampering** — substitute an equal-looking target, replay a receipt or accept malformed provider data | [Issuer and exact reference checks](../../src/SecretKit.Core/Receipts/MutationReceiptIssuer.cs), [receipt transitions](../../src/SecretKit.Core/Receipts/MutationReceipt.cs), [issuer tests](../../tests/SecretKit.Core.Tests/Receipts/MutationReceiptIssuerTests.cs) and [parser properties](../../tests/SecretKit.Infisical.Tests/Transport/Serialization/ParserPropertyTests.cs). | Maintainers review each new wire shape and mutation boundary. Host reconciles uncertain effects before another attempt. |
| **Repudiation** — mistake a local status for proof of who changed remote state | [Closed telemetry](../../src/Shared/SecretKit.Telemetry.Internal/SecretKitTelemetry.cs), [listener tests](../../tests/SecretKit.Core.Tests/SharedSource/SharedTelemetryTests.cs) and [scoped monitoring queries](../../tests/SecretKit.AzureKeyVault.Management.Tests/Audit/AuditRequestBindingTests.cs). | Host collects protected, durable audit evidence and checks provider completeness. Local correlation cannot establish identity or non-repudiation. |
| **Information disclosure** — retain a buffer after disposal or export credentials through diagnostics | [Owned material](../../src/SecretKit.Core/Material/SecretMaterial.cs), [ownership tests](../../tests/SecretKit.Core.Tests/Material/SecretMaterialOwnershipTests.cs) and [diagnostic captures](../../tests/SecretKit.AzureKeyVault.Tests/AzureDiagnosticsTests.cs). | Host protects exported strings, memory dumps, external SDK instrumentation, logs and exception sinks. |
| **Denial of service** — oversized output, stalled transport or reentrant shutdown consumes capacity | [Azure response controls](../../src/SecretKit.AzureKeyVault/Internal/AzureOriginTransport.cs), [transport tests](../../tests/SecretKit.Infisical.Tests/Transport/TransportPolicyTests.cs) and [drain tests](../../tests/SecretKit.Configuration.Tests/Snapshots/SecretSnapshotLoaderDrainTests.cs). | Host limits concurrency and isolates blocking callbacks. Deadlines are cooperative. Operators monitor provider quotas and availability. |
| **Elevation of privilege** — cross client or operation boundaries, or use metadata access to read values | [Management grants](../../src/SecretKit.Infisical.Management/Authorization/ManagementAuthorization.cs), [authority isolation](../../tests/SecretKit.Core.Tests/AuthorityIsolationTests.cs), [grant checks](../../tests/SecretKit.Infisical.Management.Tests/Access/Governance/GovernanceGrantTests.cs) and [Azure scope tests](../../tests/SecretKit.AzureKeyVault.Management.Tests/Access/ScopeAuthorityTests.cs). | Provider administrators restrict actual permissions. A locally issued grant expresses intent and cannot grant remote privileges. |

## Cryptography and correlation

The reviewed SDK paths delegate credential and MAC verification, secret generation,
at-rest encryption and password derivation to the host or provider. There is no
local secret comparison or security-sensitive random draw to qualify here. Review
any future verifier for fixed-time comparison and any secret generation for a
cryptographic random source before admission. No timing guarantee extends to
provider, host or framework behavior.

- [Receipt LocalId](../../src/SecretKit.Core/Receipts/MutationReceipt.cs) uses
  `Guid.NewGuid`. [Trace creation](../../src/Shared/SecretKit.Telemetry.Internal/SecretKitTelemetry.cs)
  uses `ActivityTraceId.CreateRandom` for correlation. Neither authorizes access.
  Issuer identity and exact reference identity control receipt transitions.
- [Management intent](../../src/SecretKit.Infisical.Management/Transport/ManagementContractException.cs)
  and [membership changes](../../src/SecretKit.Infisical.Management/Access/MembershipMutations.cs)
  use SHA-256 fingerprints to bind operation intent. Keep these out of logs. They
  do not authenticate the actor or protect a request in transit.
- [Proof serialization](../../src/SecretKit.Infisical/Authentication/InfisicalProofAuthentication.cs)
  writes the provider’s `HMAC-SHA1` method label for a supplied signature. The
  SDK performs no such signing. [Material disposal](../../src/SecretKit.Core/Material/SecretMaterial.cs)
  uses `CryptographicOperations.ZeroMemory` for owned storage.
- [Banned symbols](../../BannedSymbols.txt) and [compiled assembly checks](../../tests/SecretKit.Architecture.Tests/SecurityPolicyTests.cs)
  guard the reviewed API set. Review semantics as well as symbols when a use changes.

## Native lifecycle and recovery

An effectful GET may look safe to an HTTP handler. The opt-in policy requires
an explicit read declaration and rejects content, unknown intent and attempts
already counted by the caller. A host can mislabel an effect or stack a second
handler. Review the complete pipeline and use one retry owner. See the
[replay tests](../../tests/SecretKit.Hosting.Tests/Http/ResiliencePolicyTests.cs).

ARM facets share root authority, never a current request or receipt. A local
claim consumes the receipt even if cancellation prevents dispatch. After loss
of acknowledgement, require independent ownership and state evidence before
recovery. A missing or contradictory parent blocks automated cleanup.

For operations using a [Core receipt](../../src/SecretKit.Core/Receipts/MutationReceipt.cs),
retain the issued receipt before dispatch. Only its issuer can advance it for the
exact target from `NotDispatched` to `PossiblyDispatched`, then once to `Applied`,
`Pending`, `Rejected` or `Conflict` on sufficient evidence. Native operations can
have their own receipt types. Cancellation can consume an attempt even before
handoff. Never reuse an attempt or treat a receipt identifier as a remote
idempotency key. On timeout, cancellation or malformed response inspect retained
evidence. If handoff was possible, stop automatic replay and reconcile with an
authorized independent observation. Preserve unresolved outcomes when no such
observation is available. See [dispatch tests](../../tests/SecretKit.AzureKeyVault.Tests/DispatchBoundaryTests.cs).

| Surface | Supported observation or operation | Limit and recovery |
| --- | --- | --- |
| Infisical access token | [Supplied token source](../../src/SecretKit.Infisical/Authentication/InfisicalSuppliedTokenSource.cs) checks optional host expiry. [RevokeTokenAsync](../../src/SecretKit.Infisical/Authentication/InfisicalTokenRevocation.cs) accepts explicit material and a client-issued receipt. See [revocation tests](../../tests/SecretKit.Infisical.Tests/Authentication/TokenRevocationTests.cs). | Missing expiry is unknown. Disposal clears the source's owned copy. Previously issued copies remain separately owned. Verify remote invalidation independently. |
| Infisical raw value | [Qualified revision](../../src/SecretKit.Infisical/Secrets/InfisicalSecretRevision.cs) binds origin, scope, resource and positive version. See [revision tests](../../tests/SecretKit.Infisical.Tests/Secrets/InfisicalRevisionTests.cs). | Resolved or imported values may lack revision evidence. Never infer one from material equality or time. |
| Infisical rotation | [RotateSecretsAsync, SetAutomaticRotationAsync and progress reads](../../src/SecretKit.Infisical/Rotation/InfisicalRotationClient.cs) and [outcome tests](../../tests/SecretKit.Infisical.Tests/Rotation/RotationOutcomeTests.cs). | Acknowledgement or progress alone cannot attribute a run, establish downstream delivery or activate a client. Independently validate the new value and retire prior use. |
| Infisical SQL rotation administration | [PostgreSQL, MySQL and SQL Server configuration](../../src/SecretKit.Infisical.Management/Rotations/SqlSecretRotationFamily.cs) and [request tests](../../tests/SecretKit.Infisical.Management.Tests/Rotations/Sql/PostgresSecretRotationTests.cs). | Separate administration from runtime use. A credential check acknowledgement cannot prove database login or application cutover. |
| Infisical dynamic credentials | [AcquireDatabaseAsync, RenewAsync and RevokeAsync](../../src/SecretKit.Infisical/Dynamic/InfisicalDynamicClient.cs) and [lease tests](../../tests/SecretKit.Infisical.Tests/Dynamic/Leases/LeaseLifecycleTests.cs). | Respect lease deadlines. Stop using expired credentials. Reconcile unknown acquisition against owned evidence before cleanup. Local disposal cannot revoke remotely. |
| Azure Key Vault versions | [SetSecretAsync, GetSecretVersionAsync, GetSecretVersionsAsync and UpdatePropertiesAsync](../../src/SecretKit.AzureKeyVault/Secrets/AzureKeyVaultClient.cs) and [client tests](../../tests/SecretKit.AzureKeyVault.Tests/AzureKeyVaultTests.cs). | `ReadAsync` enforces validity. [Exact native retrieval](../../tests/SecretKit.AzureKeyVault.Tests/NativeLifecycleTests.cs) can return material with disabled or expired status if the provider permits it. Never activate such a value. Listing metadata cannot prove value access. |
| Azure Key Vault deletion | [StartDeleteSecretAsync, StartRecoverDeletedSecretAsync and CheckLifecycleStatusAsync](../../src/SecretKit.AzureKeyVault/Secrets/AzureKeyVaultClient.cs) and [observation tests](../../tests/SecretKit.AzureKeyVault.Tests/LifecycleObservationTests.cs). | Distinguish acceptance from completion. Purge is a separate destructive operation. Retention and recovery depend on provider policy. |

### Local Infisical recovery

The host controls UTC and policy. A fresh request starts its own finite lifetime
bound. Supplied credentials require independent original timing. A delayed
bootstrap must recheck the absolute ceiling before sending. A consumed login
may still be unusable, so retain dispatch evidence and prohibit automatic
replacement. The [runtime regressions](../../tests/SecretKit.Infisical.Tests/Authentication/Sessions/RuntimeSessionTests.cs)
exercise exact expiry, joined waiters, stopped children and reentrant shutdown.

Project selection belongs to the resource address. A DI key selects a client
whose authority owns its references. The provider enforces project access.
[Keyed controls](../../tests/SecretKit.Hosting.Tests/HostingRegistrationTests.cs)
use the same key name in separate projects, deny one actor, expire only that
session and check diagnostics. Cached readiness cannot prove remote validity.
Hosts must close admission on observed denial and supervise replacement.

A stale installed-child checkpoint could grant cleanup for a different launch
using the same key. The [supplied host](../../tests/SecretKit.Infisical.Conformance.Tests/Qualification/LocalProfileConformance.cs)
checks the private ledger run before adopting any effect. The causal producer
rejects observations once cleanup starts. [Restart tests](../../tests/SecretKit.Infisical.Conformance.Tests/Qualification/LocalProfileConformanceTests.cs)
and [late-report tests](../../tests/SecretKit.Infisical.Conformance.Tests/Qualification/LocalNativeProofTests.cs)
check that uncertain receipts survive. A later update can reach the provider
after the last durable create checkpoint. Both hosts withhold deletion until
the update settles. The [loopback test](../../tests/SecretKit.Infisical.Conformance.Tests/Qualification/LocalProfileFunctionalTests.cs)
applies the update and drops the reply to check for replay and premature
cleanup. This assumes a trusted local process
and protected files. Independent provider ownership, absence and exclusion of
late remote writes still require deployment evidence.

## Defensive verification map

These [OWASP ASVS 5.0.0 requirements](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)
guide review of applicable SDK behavior. This is a partial mapping without an
ASVS level or certification claim.

| Requirement | Evidence in this review | Gap or applicability |
| --- | --- | --- |
| v5.0.0-1.5.2 | Tampering row and bounded parser properties | Continue malformed, duplicate, truncated and oversized input checks per wire contract. Fixtures cannot cover all provider responses. |
| v5.0.0-4.2.5, v5.0.0-13.2.4 | Spoofing row and SDK destination checks | Host must admit endpoints and constrain injected transports, proxies and network egress. |
| v5.0.0-13.3.2 | Elevation row and [identity selection](RUNTIME_ADOPTION_SECURITY.md#identity-selection) | Actual privileges and separation require deployment evidence. |
| v5.0.0-13.3.4 | Native lifecycle table | Host sets rotation schedules and provider expiry policy, checks effects and revokes old access. |
| v5.0.0-16.2.5 | Disclosure and repudiation rows | Host tests downstream sinks and ambient context. Provider audit completeness remains unverified. |

Browser controls, end-user password verification and interactive session cookies
are outside this client library. Assess them in any consuming application that
implements those features.

## Risk decisions and release boundary

- **Accepted design limits** — Host owners control plaintext exports, credential
  chains, optional custom transports and process security. SDK maintainers keep
  these choices explicit and test safe defaults. Bounded owned material can be
  wiped. Managed strings, third-party copies and transient runtime copies cannot
  be certified erased.
- **Open provider evidence** — Deployment owners must demonstrate actor identity,
  entitlement, expiry, rotation, revocation and cleanup on the intended edition.
  Infisical pending approval still lacks owned teardown evidence. Azure live
  qualification remains deferred. Keep uncertain state visible to operators.
- **Open release evidence** — Maintainers review [source mapping](../../NuGet.Config),
  lockfile changes, dependency audit and [SPDX manifest checks](../../tests/SecretKit.Release.Tests/SbomManifestTests.cs).
  Release owners verify candidate provenance, scanner results and signing authority
  before publication. A local package or passing build grants no distribution rights.

Revisit this model when adding a credential source, transport mode, parser,
mutation, diagnostic field, package source or plaintext export. Update the linked
test and identify who resolves any failure before extending a support claim.
