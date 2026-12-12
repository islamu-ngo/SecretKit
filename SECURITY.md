# Security Policy

SecretKit handles provider credentials and secret material inside the consuming process. This unpublished preview has no established stable-release support window or security certification. The [current preview](docs/public/current-preview.md) records implemented slices and verification limits.

## Reporting a vulnerability

Send a private report to [contact@openislamu.org](mailto:contact@openislamu.org). Do not open a public issue or pull request containing an undisclosed vulnerability. Coordinate security fixes from forks through the same channel.

Include the following information in the report.

- Affected SecretKit package and version or commit.
- .NET SDK/runtime, operating system, and provider/API version or edition where relevant.
- A minimal reproduction using synthetic material and sanitized coordinates.
- Expected and observed behavior, impact, and any proposed remediation.
- Whether the evidence comes from a controlled transport or an authorized live provider.

Never send real tokens, credentials, secret values, confidential provider coordinates, or personal data. Maintainers will assess the report and coordinate disclosure and a fix where applicable. No response-time SLA or bounty is promised.

Test only environments you own or have explicit permission to assess. Reporting guidance grants no authority to scan infrastructure, access another tenant, mutate provider state, or test third-party services.

## Advisory decisions

Maintainers assess reproducibility, impact, affected versions and possible mitigations in private. They coordinate with the reporter and any affected provider, and decide whether an SDK advisory is warranted. Keep reproduction details and affected deployments private during coordination.

Only authorized project owners can approve public disclosure or package publication. These are separate decisions. A report, proposed fix or successful build authorizes neither. If access material may have escaped, the affected operator should contain exposure and arrange replacement or revocation through the provider without sharing the material with maintainers.

## SDK security boundaries

- **Authority:** Hosts select the client, origin, and credentials explicitly. References bind to that client. Provider policy enforces access. Metadata visibility is not value-read permission.
- **Ownership:** Successful reads contain independently owned disposable material. Protected values and coordinates stay out of default formatting, serialization, exceptions, and SDK diagnostics.
- **Plaintext export:** `Reveal` and configuration export deliberately create managed strings. Disposing the original buffer cannot erase exported strings or downstream copies.
- **Networking:** SDK-owned transports apply the documented origin, response-budget, redirect, retry, and diagnostic controls. Injected transports, credentials, proxies, and host instrumentation remain host-owned boundaries.
- **Effects:** Cancellation propagates. Supported mutations retain pre-dispatch receipts. Uncertain writes are not silently retried. Approval submission is not evidence of application or downstream delivery.
- **Lifecycle:** Optional hosting starts through explicit host participation. Application activation, readiness, persistence, and replica convergence remain consumer responsibilities.

The [threat model](docs/internal/THREAT_MODEL.md) maps current controls to source, offline tests and unresolved risks. The [runtime contracts](docs/internal/RUNTIME_CONTRACTS.md) describe design invariants. Controlled tests cannot establish live permissions, provider editions or cloud compatibility. Native AOT evidence applies only to the tested package graphs and platform. Azure live verification remains deferred.

## Application responsibility

Use least-privilege runtime and administrative identities, protect credential injection, review host diagnostics, and dispose owned material after use. Review configuration debug views, logs, exception sinks, and downstream clients before exporting plaintext. SecretKit is not a vault, process-isolation boundary, or forensic-erasure guarantee.

Default-surface capture does not authorize recording complete requests,
authorization headers, exported values or process memory. Explicit host
instrumentation and downstream plaintext copies remain host responsibilities.
The nonpackable demo diagnostic observer is a test fixture, not a production
redaction component. See the [runtime adoption security contract](docs/internal/RUNTIME_ADOPTION_SECURITY.md)
for the tested surfaces and unqualified combinations.

Report a reproducible failure of the SDK boundaries even when it requires a particular host configuration. Report provider service vulnerabilities through the provider’s private channel as well. Describe the SDK’s role and distinguish observed behavior from suspected causes.
