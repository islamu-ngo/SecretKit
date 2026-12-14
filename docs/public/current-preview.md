# Current local preview

> **Audience:** Application developers and support evaluators
> **Status:** Implemented development subsets; unpublished, not ready for production
> **Owner:** SecretKit maintainers
> **Last verified:** 2026-12-12 local documentation and offline evidence review. Native provider, multi-OS CI and publication gates remain open.
> **Source anchors:** [Package inputs](../../Directory.Build.props),
> [local profile](../internal/local/infisical-runtime.json),
> [project map](../../PROJECTS.md), [support reference](provider-support.md)

The [Infisical Free prerelease scope](provider-support.md#infisical-free-prerelease-scope)
has a separate release policy. No package is approved for publication.
Rebuild callers after removing project and issuance fields from runtime
options. See the [migration guide](../internal/releases/remediation-migration.md).

The separate [runtime-hardening evidence profile](../internal/compatibility/runtime-hardening-profile.md)
covers explicit safe/host-controlled transport, acquired generations, renewal
and bounded shutdown from original packages. Its controlled installed results
are distinct from native deployment observations and do not alter the existing
17-case functional or 21-case native denominators.

**Rebuild existing consumers.** Azure administration now groups operations under
five properties. Optional HTTP retries require explicit read intent and no body.
See the [migration guide](../internal/releases/remediation-migration.md#breaking-changes-within-the-development-preview).

SecretKit implements .NET 10 secret reads, metadata inventory, selected native
operations and optional runtime composition for Infisical and Azure Key Vault.
**In development. Not ready for production. APIs may change without backward
compatibility.** Package presence does not mean complete provider support.

## Recent source verification

The [remediation decision](../internal/adr/ADR-008-architecture-quality-remediation.md)
records the December Linux x64 package checks. The native executable exercised
six installed packages offline. It gives no Azure AOT or live-provider guarantee.
Use the [migration guide](../internal/releases/remediation-migration.md) before
rebuilding consumers against preview 2. A new build needs its own evidence.

The [current qualification limits](qualification-limitations.md) and
[November evidence ledger](../internal/compatibility/provider-engineering-2026-11.md)
reconcile the later v0.167.12 playground, committed SDK fixes, provisioning and
local/remote installed narratives. No Enterprise license was available for full
playground qualification. Selected child effects succeeded, but native
principal/API-revision proofs, licensed and external-resource cases, Azure,
platform CI and release gates remain open. The following dated increments
remain historical evidence, not a claim that qualification is complete.

The November 16 offline hardening increment on SDK **10.0.404** (runtime
**10.0.15**) adopts `.NET 10` `System.Threading.Lock`, pre-operation disposal
guards, `CA2007` `ConfigureAwait(false)` across `src/`, shared pooled
`ArrayPool<byte>` + `CryptographicOperations.ZeroMemory` HTTP JSON readers with
`AllowDuplicateProperties = false`, `SearchValues<char>` correlation checks,
scoped Azure `ControlledTransport` status checks, unified `SqlRotation*`
types with non-backtracking `[GeneratedRegex]`, pruned redundant auth
projection flags, `InfisicalDatabaseCredentials.UseUsername`/`UsePassword`
span accessors, zero `[RequiresUnreferencedCode]` across the then-five
`<IsAotCompatible>true</IsAotCompatible>` packages (`Core`, `Infisical`,
`Infisical.Management`, `Configuration`, `Hosting`), and embedded/verified
filtered SPDX 2.2 SBOM manifests (`Microsoft.Sbom.Targets 4.1.13`) in Release
`.nupkg` archives. Primary-contract-gated operations (`G01` approval, causal
audit/share, three Azure denied-authority rows, Event Grid `O09–O12`), live
48-family qualification, `windows-2025` / `macos-15` CI execution, downstream
NativeAOT/Azure trimming (`G4`), and publication remain open gates.

The November 15 [operator host example](interactive-hosts.md) adds a nonpackable
offline sample and public-seam Consumer tests for capitalization/rotation
preflight, explicit folder creation, one-item bulk deletion and the actual
review/apply/readiness/sign-out entrypoint. It preserves pending, partial and
uncertain receipts without replay. These source workflows are separate from
installed archive, live-provider and hosted-platform qualification; no new
native result or production-readiness claim follows.

The November 5 documentation inspection records the implemented
[enterprise hardening contracts](../internal/adr/ADR-005-enterprise-hardening-contracts.md):
operation-specific strict response acceptance, explicit identity replacement,
independent Infisical request/response limits and a default cooperative deadline.
Azure empty-tag clearing has controlled wire/readback and uncertainty tests.
These contracts have source and controlled verification; native qualification
remains separate. The [supplemental enterprise profile](../internal/compatibility/enterprise-hardening-profile.md)
has scoped owner-local Infisical S24 admission; Azure positive admission still
needs its native provenance producer connection. Six packages (`Core`, `Infisical`, `Infisical.Management`, `Configuration`,
`Hosting`, `Hosting.Infisical`) set `IsAotCompatible`. AzureKeyVault,
AzureKeyVault.Management and Hosting.AzureKeyVault remain non-AOT (`G4`).
The Azure Hosting adapter registers an explicitly selected runtime with
optional local health checks; it needs neither Infisical nor neutral Hosting.
None of the Hosting packages requires Configuration. Sovereign management,
full downstream NativeAOT and Azure trimming certification require the named
[demand and evidence gates](../internal/INTEGRATION_QUALITY_FOLLOW_UPS.md).

The November 1 integration-quality increment adds strict UTF-8 ownership, closed
failure reasons, native operation budgets, explicit runtime/DI ownership, optional
absence, bounded collection and prepared configuration. Focused offline suites
passed 20 Core, 69 Configuration, 505 Infisical and 42 Hosting cases. These source
results do not qualify archives: each exact local cohort still requires the
canonical repository/installed checks and its matching content record. Native
provider and remote source-debugging claims require their separate evidence.

Management results now preserve protected authentication JSON and permission
conditions without inferring effective policy; see [management](providers/management.md).
The nonpackable [Azure conformance host](../../tests/SecretKit.AzureKeyVault.Conformance.Tests/README.md)
also includes explicit sender validation and an owned HTTPS receiver.

The October 31 source build, pack and full solution run passed all 4,642 tests.
Separate signed-token and real TLS/lifetime checks passed. These results do not
establish native provider, hosted-platform, enrollment or retention evidence,
and do not change any qualification denominator.

## Start with your task

| Task | Guide |
| --- | --- |
| Choose packages and understand support limits | [Provider support](provider-support.md), [provider guide index](providers/README.md) |
| Install exact local package originals | [Local packages](local-packages.md), [getting started](getting-started.md) |
| Read values and own their lifetime | [Core API](core-api.md), [Infisical](providers/infisical.md), [Azure Key Vault](providers/azure-key-vault.md) |
| Collect required settings and replace local generations | [Configuration and runtime](configuration-and-runtime.md) |
| Compose explicit login, renewal and shutdown | [Authentication and hosting](authentication-and-hosting.md) |
| Perform separately authorized administrative work | [Management](providers/management.md) |
| Learn installed console, worker and web workflows | [Demos and recovery](demos-and-recovery.md) |
| Diagnose outcomes or assess adoption | [Troubleshooting](troubleshooting.md), [adoption and value](adoption-and-value.md) |

## Candidate and version authority

The tracked [local profile](../internal/local/infisical-runtime.json) selects
`0.2.0-integration.4`, five packages (Core, Infisical, Configuration, Hosting and Hosting.Infisical),
eight native members and the S01-S16 scenario denominator. Configuration and
Hosting are independently optional for applications. This profile is distinct
from the nine-package family and the default `0.1.0-preview.2` version in
[Directory.Build.props](../../Directory.Build.props). See the [preview migration
guide](../internal/releases/remediation-migration.md) for breaking changes.

Use the [local preparation/check recipe](local-packages.md) to bind exact source,
profile, record bytes and original archive hashes. A version string, successful
pack or relocatable feed alone does not establish an installed or native-qualified
candidate. Local preparation grants no listed or unlisted publication authority.
The current workstream prioritizes Infisical local evaluation; Azure and retained
management remain supported only to their documented implemented/evidence scope.

## Implemented capabilities

- Authority-bound common reads return independent disposable material and bounded
  outcomes. Inventory returns metadata, not proof that an intended identity can
  acquire values. Coordinates, origins, identities and cancellation are explicit.
- Infisical adds qualified raw, non-imported revisions, selected writes, explicit
  Universal/proof authentication, token renewal/revocation, organization/import,
  dynamic-secret and rotation subsets. See the [family map](provider-support.md).
- Azure adds selected/versioned reads, SetSecret, metadata, deleted-secret,
  backup/restore and explicit lifecycle checks. Native validity inspection and
  ordinary consumption have different contracts.
- Optional Configuration prepares required/explicitly optional local generations,
  retains proven absence and exports null masks. Bounded collection and a prepared
  owner retain explicit managed-string export. Optional Hosting starts token maintenance
  only through host startup and retains explicit recovery after uncertainty.
- Separate management packages expose typed administration under selected
  administrative credentials; visibility and configuration do not prove runtime
  delivery or effective permissions.

The [runtime contracts](../internal/RUNTIME_CONTRACTS.md) retain ownership,
bounded transport, receipts and cancellation rules. There is no fallback
principal, hidden material cache, automatic mutation replay, remote transaction
or application activation engine. Revealing/exporting material creates ordinary
managed strings that disposal cannot erase process-wide.

## Evidence and current limits

See [what can be verified now](qualification-limitations.md#what-can-be-verified-now)
for the scope of local checks, installed packages, the Infisical playground
and Azure. Each run covers only its recorded inputs and environment. The
[development checkpoints](../internal/compatibility/development-checkpoints.md)
retain historical counts.

The owned Infisical v0.166.3 narrative on 2026-10-10 covered selected installed
reads, denial/isolation, bootstrap/export and generation workflows. It does not
qualify refreshed local archives or every native family. The
[local-profile ledger](../internal/compatibility/infisical-local-profile.md)
separates offline proof protocols, 17-case development-functional acceptance and
full 21-case native qualification. Supplied-token deployment/principal/policy
bindings remain unavailable; causal issuance is a separate proof path, not
introspection of arbitrary tokens. S15 cannot pass from declaration-only input.

Azure live effects, complete Infisical permissions/editions/issuers, SQL backend
effects, import replication and gateway/proxy deployment remain separate gates.
Package-only Infisical Runtime and Management NativeAOT probes passed
offline on Linux x64 on December 1, 2026. They do not establish downstream
application compatibility, Azure trimming, or hosted platform qualification. The
[demos guide](demos-and-recovery.md) scopes controlled measurements and app evidence.

The broad third-party connection/sync catalog is [removed](connector-scope-decision.md);
native SQL rotation and existing gateway/proxy administration remain. Database
drivers do not ship in SecretKit; [database credentials](database-credentials.md)
stay opaque in Core. Frozen provider research is not current admission.
