# ADR-008 — Architecture quality and assurance

> **Status** Accepted 2026-12-08. Implementation evidence reviewed 2026-12-12.
> **Owner** SecretKit architecture maintainers.
> **Scope** Supersedes only the shared-source inclusion mechanism in
> [ADR-007, A4](ADR-007-nswag-decoupled-hosting-and-gate-preserving-release.md#a4-nine-packages-with-decoupled-hosting-and-shared-internal-source).

## Context

The architecture review identified 35 findings. The subsequent engineering
review and December 10 revalidation of the Islamic Value Sensitive Design
assessment prioritized protecting material and avoiding confused authority,
unintended dispatch and unintended disclosure. Two clients can use identical
coordinates under different credentials. A coordinate match must never
authorize cross-client use. A cancelled write can have a remote effect.

## Adopted decisions

| Decision | Contract and implementation |
|---|---|
| D1 | Retain nine packages. [Shared.props](../../../src/Shared/Shared.props) defines the internal source groups. Consumers compile the same bytes without an extra runtime dependency. |
| D2 | Use explicit read outcomes. Only a definitive provider response can establish absence. Omission from visible inventory stays unknown. |
| D3 | [SecretError](../../../src/SecretKit.Core/Outcomes/SecretError.cs) owns the closed failure classification and retry advice. Advice grants no authority to replay. |
| D4 | The [Azure mutation coordinator](../../../src/SecretKit.AzureKeyVault/Internal/AzureMutationCoordinator.cs) serializes mutations per client. The private issuer and exact reference bind the one-use receipt. Cancellation before authenticated dispatch can consume the attempt while evidence stays NotDispatched. |
| D5 | [SecretMaterial](../../../src/SecretKit.Core/Material/SecretMaterial.cs) bounds owned UTF-8 at 1 MiB. Pin owned storage, clear temporary snapshots in finally blocks and treat exported strings as independent plaintext. Provider limits may be lower. |
| D6 | Retain typed operations and meaningful presence distinctions. Generate internal descriptors. Review public identities, including nested types, against package baselines without imposing a type quota. |
| D7 | Build generated wire and descriptor files under intermediate output. [Regeneration checks](../../../eng/verify-generated.sh) compare two clean runs. |
| D8 | Use ActivitySource and Meter. [Synchronous observer isolation](../../../src/Shared/SecretKit.Telemetry.Internal/SecretKitTelemetry.cs) clears the ambient Activity for callbacks and restores it afterward. Unrelated AsyncLocal data remains outside that guarantee. |
| D9 | Preserve public namespace ownership and organize implementation by capability. See [project map](../../../PROJECTS.md). |
| D10 | Keep ordinary, conformance and installed-package lanes separate. Enforce per-assembly line and branch floors of 80% and 70%, and a 70% Core mutation floor. |

The [migration guide](../releases/remediation-migration.md) describes the
breaking changes. In particular, create an Infisical scope through its
connection. Both capabilities must belong to that instance. A bounded scan
returns selection and completeness together. Its failure exposes neither.

## Engineering requirements and limits

D11 calls for validated semantic types with explicit text boundaries. D12
requires semantic argument checks and nominal records where positional
construction obscures intent. Suspected swaps require human review. D13 sets
limits of 50 lines per method, cyclomatic complexity 10 and 300 lines per type
unless a type exception is justified. Hosting may validate existing descriptors
once before changing registration. D14 requires security diagnostics and
banned API checks. D15 requires documented, nullable-aware contracts and
cancellation and disposal consistent with ownership. These are acceptance
criteria. Individual gates establish only the scope they check.

D16 covers custody, authorization, diagnostics, transport and release
authority. See the [threat model](../THREAT_MODEL.md). No SDK check can
control a hostile host, erase exported strings or establish a provider grant.

## Evidence and consequences

The December 12 Linux x64 run verified nine preview package and symbol pairs,
two independent integration builds, the six AOT-compatible packages through
two installed probes and the ordinary, offline conformance and post-pack
lanes. All five assemblies cleared both coverage floors. The Core mutation
run exceeded 70% and left surviving mutants, including cleanup paths. These
observations do not establish physical erasure, live entitlement, Azure AOT,
hosted CI enforcement, signing or publication.

Continue to verify the [runtime contracts](../RUNTIME_CONTRACTS.md) and
[provider support](../../public/provider-support.md) independently of package
identity. A breaking preview change requires caller migration and new evidence.
