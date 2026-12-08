# Security Policy

SecretKit handles provider credentials and secret material inside the consuming process. This unpublished preview has no established stable-release support window or security certification. The [current preview](docs/public/current-preview.md) records implemented slices and verification limits.

## Reporting a vulnerability

Send a private report to [contact@openislamu.org](mailto:contact@openislamu.org). Do not open a public issue or pull request containing an undisclosed vulnerability. Coordinate security fixes from forks through the same channel.

Include:

- Affected SecretKit package and version or commit.
- .NET SDK/runtime, operating system, and provider/API version or edition where relevant.
- A minimal reproduction using synthetic material and sanitized coordinates.
- Expected and observed behavior, impact, and any proposed remediation.
- Whether the evidence comes from a controlled transport or an authorized live provider.

Never send real tokens, credentials, secret values, confidential provider coordinates, or personal data. Maintainers will assess the report and coordinate disclosure and a fix where applicable; no response-time SLA or bounty is promised.

Test only environments you own or have explicit permission to assess. Reporting guidance grants no authority to scan infrastructure, access another tenant, mutate provider state, or test third-party services.

## SDK security boundaries

- **Authority:** Hosts select the client, origin, and credentials explicitly. References bind to that client. Provider policy enforces access; metadata visibility is not value-read permission.
- **Ownership:** Successful reads contain independently owned disposable material. Protected values and coordinates stay out of default formatting, serialization, exceptions, and SDK diagnostics.
- **Plaintext export:** `Reveal` and configuration export deliberately create managed strings. Disposing the original buffer cannot erase exported strings or downstream copies.
- **Networking:** SDK-owned transports apply the documented origin, response-budget, redirect, retry, and diagnostic controls. Injected transports, credentials, proxies, and host instrumentation remain host-owned boundaries.
- **Effects:** Cancellation propagates. Supported mutations retain pre-dispatch receipts; uncertain writes are not silently retried. Approval submission is not evidence of application or downstream delivery.
- **Lifecycle:** Optional hosting starts through explicit host participation. Application activation, readiness, persistence, and replica convergence remain consumer responsibilities.

Exact implemented behavior is described in the [current preview](docs/public/current-preview.md); design invariants are in [runtime contracts](docs/internal/RUNTIME_CONTRACTS.md). Controlled offline tests do not establish live permissions, editions, cloud compatibility, Native AOT, or trimming support. Azure live verification remains deferred.

## Security architecture (target state after architecture-quality remediation)

The remediation plan's Phase 7 makes the following invariants machine-enforceable.
They describe the **target state**; until the phase lands, the implemented
subset is documented in the [runtime contracts](docs/internal/RUNTIME_CONTRACTS.md)
and [security and ownership](docs/public/security-and-ownership.md) pages.

- **Memory:** Secret material is represented as byte buffers (`byte[]` /
  `ReadOnlyMemory<byte>`), zeroized via `CryptographicOperations.ZeroMemory` on
  dispose, pinned where feasible, with a documented maximum size; `SecureString`
  is not used; managed strings at `Reveal()` and configuration-export boundaries
  are documented as unavoidable copies.
- **Cryptography:** `RandomNumberGenerator` only; constant-time comparison via
  `CryptographicOperations.FixedTimeEquals` for tokens, MACs and secrets; AEAD
  with unique nonces; slow KDFs for passwords; no MD5/SHA1 for security and no
  ECB/CBC-without-HMAC.
- **Transport:** TLS 1.2+/1.3 with version selection deferred to the OS;
  certificate pinning supported; no custom certificate-validation bypass; no
  secrets in query strings; redirects, origins and response budgets governed by
  SDK contracts.
- **Authentication:** Least-privilege, scoped, short-lived tokens; workload
  identity preferred; no long-lived credentials in configuration or environment;
  credential injection is host-owned; distinct administrator/consumer/auditor roles.
- **Isolation:** Tenant scope in every lookup/key; no cross-tenant leakage;
  composite keys; data-layer checks as defense in depth.
- **Lifecycle:** Rotation, revocation, expiry and versioning; pre-dispatch
  receipts for uncertain writes; no silent retry of uncertain writes;
  idempotency keys for mutations.
- **Audit:** Metadata-only events (who, what, when, from where, request id);
  secret values never logged; credentials in URIs redacted; tamper-resistant
  forwarding.
- **Redaction:** No secret value in `ToString`, exception messages, log
  templates, `Activity`/`Meter` tags or diagnostics; SDKs log events and
  identifiers, not payloads; redaction verified by tests.
- **Defaults:** Fail-closed; no plaintext export by default (`Reveal()` is
  explicit); metadata visibility is not value-read permission.
- **Supply chain:** Lock files, NuGetAudit, package source mapping, SBOM,
  author signing and secret scanning in CI; security code-quality rules and
  IL2026/IL3050 at error for AOT-compatible packages; a `BannedSymbols.txt`
  policy forbidding insecure serializers, CAS, remoting, DCOM and reflection-based
  activation in hot paths. Every suppression requires a justification and an
  architecture-test allowlist entry.

A STRIDE threat model lives at
[docs/internal/THREAT_MODEL.md](docs/internal/THREAT_MODEL.md) (added by Phase 7).
A repository-owned Roslyn analyzer suite (`SK0001`–`SK0006`) enforces
named-argument readability and nominal-record modernization; see D12.

## Application responsibility

Use least-privilege runtime and administrative identities, protect credential injection, review host diagnostics, and dispose owned material after use. Review configuration debug views, logs, exception sinks, and downstream clients before exporting plaintext. SecretKit is not a vault, process-isolation boundary, or forensic-erasure guarantee.

Default-surface capture does not authorize recording complete requests,
authorization headers, exported values or process memory. Explicit host
instrumentation and downstream plaintext copies remain host responsibilities.
The nonpackable demo diagnostic observer is a test fixture, not a production
redaction component. See the [runtime adoption security contract](docs/internal/RUNTIME_ADOPTION_SECURITY.md)
for the tested surfaces and unqualified combinations.

Report a reproducible failure of the SDK's stated boundaries even when it requires a particular host configuration. Provider service vulnerabilities belong with the provider as well; explain SecretKit's role without assuming a remote service issue is an SDK defect.
