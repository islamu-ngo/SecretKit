# Current provider support

> **Audience:** Developers selecting packages and reviewers assessing support
> **Status:** Implemented subsets with offline evidence; incomplete live qualification
> **Owner:** SecretKit maintainers
> **Last verified:** 2026-12-12 source links and installed Linux x64 NativeAOT probes. Live qualification remains incomplete.
> **Source anchors:** [Projects](../../PROJECTS.md), [package inputs](../../Directory.Build.props),
> [local profile](../internal/local/infisical-runtime.json), source/test links below

**In development. Not ready for production. Unpublished.** All packages target
.NET 10. Read [current preview](current-preview.md) for candidate/version authority
and [provider guides](providers/README.md) for usage. Tables below describe
implemented subsets, not complete vendor APIs or permissions granted to a caller.
Tests linked here are authored evidence surfaces, not a claim they were rerun.

For individual operations, consult the current [Infisical](../internal/releases/admission/infisical.json)
and [Azure Key Vault](../internal/releases/admission/azure-key-vault.json) admission
policies. Each operation names the SDK member, effect, prerequisites and required
cases. These are [qualification requirements](../internal/DELIVERY_AND_MAINTENANCE.md#admission-policy-is-not-a-populated-registry).
Only a recorded run can establish which cases passed.

## Infisical Free prerelease scope

The [reviewed selection](../internal/releases/admission/infisical-free-preview.json)
defines the planned support boundary. Public qualification is **on hold**.

| Area | In scope for qualification | Experimental or outside this preview |
| --- | --- | --- |
| Authentication | Universal Auth without an organization override, direct and deferred finite sessions, explicit renewal and recovery | Periodic policy, other login methods and organization overrides |
| Reads | Direct raw shared values, latest and pinned versions, native revision evidence, scoped reads and folder metadata | Imports, expansion and dynamic leases |
| Changes | Create and update a shared raw value with a retained receipt and independent readback | Bulk operations, approval workflows, deletion and rotation |
| Integration | Keyed hosting, required delivery, readiness and optional configuration | Management packages, Azure and application deployment orchestration |

Unqualified methods remain callable. A missing or concealed key can yield
`NotFoundOrInaccessible`. Treat that outcome as unknown, including for optional
selections. After an uncertain mutation, preserve its receipt and reconcile
with a separately authorized reader before deciding what to do next.

SecretKit targets only the latest releases of its providers, including
Infisical. Operators are responsible for keeping deployments current; SecretKit
does not maintain compatibility with older provider releases. This policy
does not imply that the current release has passed live qualification.

For the current blockers, including the playground's unavailable Enterprise
entitlements, missing native principal proof and selected failed cases, read
[qualification limits](qualification-limitations.md). The
[November ledger](../internal/compatibility/provider-engineering-2026-11.md)
separates observed effects from strict qualification and records later
local/remote narrative evidence without replacing historical denominators.

## Nine packages, separately selected

| Package | Implemented responsibility | Source, usage and offline evidence |
| --- | --- | --- |
| `SecretKit.Core` | BCL-only authority-bound references, reads, metadata inventory, outcomes, disposable material and mutation receipts | [Source](../../src/SecretKit.Core/), [Core API](core-api.md), [tests](../../tests/SecretKit.Core.Tests/) |
| `SecretKit.Infisical` | Runtime reads/writes and typed native authentication, organization/import, dynamic and rotation subsets | [Native source guide](../../src/SecretKit.Infisical/README.md), [usage](providers/infisical.md), [tests](../../tests/SecretKit.Infisical.Tests/) |
| `SecretKit.AzureKeyVault` | Secret data plane and native lifecycle | [Native source guide](../../src/SecretKit.AzureKeyVault/README.md), [usage](providers/azure-key-vault.md), [tests](../../tests/SecretKit.AzureKeyVault.Tests/) |
| `SecretKit.Infisical.Management` | Selected identity, authentication, project, access, governance, SQL rotation and gateway/proxy administration | [Source guide](../../src/SecretKit.Infisical.Management/README.md), [usage](providers/management.md), [tests](../../tests/SecretKit.Infisical.Management.Tests/) |
| `SecretKit.AzureKeyVault.Management` | Vault, access, role, private-connection, notification and audit subsets | [Source guide](../../src/SecretKit.AzureKeyVault.Management/README.md), [usage](providers/management.md), [tests](../../tests/SecretKit.AzureKeyVault.Management.Tests/) |
| `SecretKit.Extensions.Configuration` | Required/explicitly optional collection, bounded ordinal work, acquired local generations, prepared ownership and explicit string export | [Source guide](../../src/SecretKit.Extensions.Configuration/README.md), [usage](configuration-and-runtime.md), [tests](../../tests/SecretKit.Configuration.Tests/) |
| `SecretKit.Extensions.Hosting` | Provider-neutral HTTP pipelines and opt-in read retry | [Source guide](../../src/SecretKit.Extensions.Hosting/README.md) |
| `SecretKit.Extensions.Hosting.Infisical` | Explicit Infisical token maintenance, material-free health and bounded stop/drain | [Source guide](../../src/SecretKit.Extensions.Hosting.Infisical/README.md), [usage](authentication-and-hosting.md), [tests](../../tests/SecretKit.Hosting.Tests/) |
| `SecretKit.Extensions.Hosting.AzureKeyVault` | Explicit Azure runtime registration and local configuration health | [Source guide](../../src/SecretKit.Extensions.Hosting.AzureKeyVault/README.md), [installed probe](../../tests/fixtures/SecretKit.AzureHostingConsumer/) |

There is no umbrella dependency. Runtime reads do not require management.
Configuration and Hosting are independently optional. Neutral Hosting depends on Core;
Infisical Hosting adds Infisical and neutral Hosting; Azure Hosting depends on
Core and the Azure runtime only within SecretKit. Neither needs Configuration.
The local profile selects five of the nine release packages.

Core, Configuration, Hosting, Hosting.Infisical, Infisical and Infisical.Management
set `IsAotCompatible`. All three Azure packages remain non-AOT. Every release package
must pass the archive and filtered SPDX 2.2 SBOM checks; the project setting does
not qualify a downstream NativeAOT application ([G4](../internal/adr/ADR-005-enterprise-hardening-contracts.md)).
Full NativeAOT/Azure trimming or a named sovereign management deployment
requires a separately evidenced proposal.
See the [exact public-cloud selections](providers/management.md#arm-and-audit-cloud-selection);
endpoint declaration and implemented acceptance do not establish live support.

## Infisical retained native families

All rows have controlled offline test coverage; live evidence is narrower and
deployment-specific. Follow the linked source guide for exact input/result variants.

| Family | Exact source and tests | Qualification boundary |
| --- | --- | --- |
| Common reads, direct-folder inventory, selected create/value update | [Client](../../src/SecretKit.Infisical/Secrets/InfisicalSecretClient.cs), [read tests](../../tests/SecretKit.Infisical.Tests/Secrets/InfisicalReadTests.cs), [mutation tests](../../tests/SecretKit.Infisical.Tests/Mutations/InfisicalMutationTests.cs) | Explicit visibility/scope/version checks; inventory is not material delivery. Historical owned read/write narratives do not cover every route. |
| Qualified raw resource revisions and host-owned networking | [Revision](../../src/SecretKit.Infisical/Secrets/InfisicalSecretRevision.cs), [revision tests](../../tests/SecretKit.Infisical.Tests/Secrets/InfisicalRevisionTests.cs), [transport tests](../../tests/SecretKit.Infisical.Tests/Transport/InfisicalTransportOwnershipTests.cs) | Only Raw with imports disabled; returned resource identity and positive version required. Equality does not transfer client authority. Private-network/deployment qualification remains separate. |
| Universal and proof login exchanges | [Universal](../../src/SecretKit.Infisical/Authentication/InfisicalUniversalAuthentication.cs), [proofs](../../src/SecretKit.Infisical/Authentication/InfisicalProofAuthentication.cs), [Universal tests](../../tests/SecretKit.Infisical.Tests/Authentication/UniversalAuthenticationTests.cs), [proof tests](../../tests/SecretKit.Infisical.Tests/Authentication/ProofAuthenticationTests.cs) | AliCloud, AWS, Azure, GCP, JWT, Kubernetes, LDAP, OCI, OIDC, SPIFFE and TLS-certificate proofs are host-supplied. No issuer acquisition/signing, fallback identity or full issuer/mTLS qualification. |
| Token lifetime, renewal and revocation | [Session](../../src/SecretKit.Infisical/Authentication/Renewal/InfisicalPeriodicTokenSession.cs), [revocation](../../src/SecretKit.Infisical/Authentication/InfisicalTokenRevocation.cs), [revocation tests](../../tests/SecretKit.Infisical.Tests/Authentication/TokenRevocationTests.cs), [Hosting tests](../../tests/SecretKit.Hosting.Tests/) | Original finite ceilings and explicit recovery survive handoff. Historical v0.166.3 observations are scoped; no arbitrary-token principal proof, longevity promise or automatic replay. |
| Environments, tags, folders, bounded bulk secrets and validation rules | [Organization](../../src/SecretKit.Infisical/Organization/Organization.cs), [bulk](../../src/SecretKit.Infisical/Secrets/NativeBulk.cs), [validation](../../src/SecretKit.Infisical/Organization/ValidationPolicies.cs), [tests](../../tests/SecretKit.Infisical.Tests/Organizations/OrganizationTests.cs) | Native authority and receipts required for writes; batches are not transactions. Permissions, regex semantics and unsupported variants remain native gates. |
| Imports, reference resolution and fresh intended-identity delivery | [Imports](../../src/SecretKit.Infisical/Imports/Imports.cs), [effects](../../src/SecretKit.Infisical/Imports/ImportEffectObservation.cs), [effect tests](../../tests/SecretKit.Infisical.Tests/Imports/ImportEffectTests.cs), [reference tests](../../tests/SecretKit.Infisical.Tests/Secrets/ReferenceBoundaryTests.cs) | Configuration success is not replication or destination approval/application; intended-identity denial is not replaced by admin visibility. |
| Dynamic definitions, credential acquisition and lease lifecycle | [Dynamic client](../../src/SecretKit.Infisical/Dynamic/InfisicalDynamicClient.cs), [profiles](../../src/SecretKit.Infisical/Dynamic/Profiles/), [definition tests](../../tests/SecretKit.Infisical.Tests/Dynamic/Definitions/DynamicDefinitionTests.cs), [lease tests](../../tests/SecretKit.Infisical.Tests/Dynamic/Leases/LeaseLifecycleTests.cs) | 28 definition-input profiles do not mean 28 qualified credential backends. Complete non-SQL/Kubernetes result schemas and downstream revocation effects remain gaps; see [dynamic evidence](../internal/compatibility/dynamic-lifecycle-evidence.md). |
| Rotation reads, triggers and result observations | [Rotation](../../src/SecretKit.Infisical/Rotation/InfisicalRotationClient.cs), [tests](../../tests/SecretKit.Infisical.Tests/Rotation/RotationOutcomeTests.cs), [evidence](../internal/compatibility/rotation-progress-evidence.md) | Native acknowledgements are not independent SQL credential changes or consumer convergence. Historical license rejection remains a failed gate. |

Approval administration, access requests, point-in-time recovery, insights and
webhook administration remain
[`ContractNotEstablished`](../../src/SecretKit.Infisical/Internal/InfisicalContractAvailability.cs),
with permission not checked. They are static capability evidence, not callable
administrative stubs. Approval effects on an implemented mutation still remain
distinct from applied material.

## Retained administration

The [Infisical descriptor inventory](../internal/providers/infisical-management-descriptors.md)
maps each factory to its operation and wire bindings. The [parity tests](../../tests/SecretKit.Architecture.Tests/ManagementOperationParityTests.cs)
check the reviewed matrix against the SDK. The smaller basic operation inventory
below covers only its five named families.

| Family | Source and evidence | Limits |
| --- | --- | --- |
| Infisical projects, scoped access, identities, memberships, roles/privileges and governance | [Management source](../../src/SecretKit.Infisical.Management/), [basic operation inventory](../../src/SecretKit.Infisical.Management/operation-coverage.json), [tests](../../tests/SecretKit.Infisical.Management.Tests/) | 122 research rows / 121 callable projections across five basic families, not all retained administration. Returned conditions have protected, lossless access, not an authorization evaluator. Explicit identity/project coordinates and audit replacement rules apply. Audit settings readback is not event-production proof. |
| Infisical authentication configuration and credential administration | [Source guide](../../src/SecretKit.Infisical.Management/README.md), [identity auth tests](../../tests/SecretKit.Infisical.Management.Tests/Identities/Authentication/IdentityAuthenticationTests.cs), [cloud auth tests](../../tests/SecretKit.Infisical.Management.Tests/Identities/Authentication/CloudIdentityAuthenticationTests.cs), [returned-field tests](../../tests/SecretKit.Infisical.Management.Tests/Identities/Authentication/AuthenticationProjectionTests.cs) | Unconstrained returned nodes are retained as protected JSON. Universal/Token and named external strategy subsets still do not establish all authentication row variants, issuers, trusted-IP semantics or credential DELETE contracts. |
| Infisical SQL rotation configuration and gateway/proxied services | [Source guide](../../src/SecretKit.Infisical.Management/README.md), [rotation tests](../../tests/SecretKit.Infisical.Management.Tests/Rotations/Sql/PostgresSecretRotationTests.cs), [gateway tests](../../tests/SecretKit.Infisical.Management.Tests/Gateways/GatewayAdministrationTests.cs), [proxy tests](../../tests/SecretKit.Infisical.Management.Tests/Gateways/ProxiedServiceAdministrationTests.cs) | Existing connection references are not the removed connector catalog. Metadata does not deploy an agent/proxy or prove SQL effects. |
| Azure subscription discovery and vault/access-policy/private-connection/private-link administration | [Vaults](../../src/SecretKit.AzureKeyVault.Management/Vaults/VaultOperations.cs), [private connections](../../src/SecretKit.AzureKeyVault.Management/PrivateNetworking/PrivateConnectionAdministration.cs), [subscriptions](../../src/SecretKit.AzureKeyVault.Management/Subscriptions/SubscriptionAdministration.cs), [tests](../../tests/SecretKit.AzureKeyVault.Management.Tests/) | Public-cloud endpoint subset; bounded subscription discovery under the selected identity. No private endpoint provisioning, directory lookup or effective-permission proof; live subscription visibility is unverified. |
| Azure role assignment and role definition inspection | [Roles](../../src/SecretKit.AzureKeyVault.Management/Access/RoleAdministration.cs), [support inventory](../../src/SecretKit.AzureKeyVault.Management/Internal/OperationSupport.cs), [tests](../../tests/SecretKit.AzureKeyVault.Management.Tests/) | Typed vault scope and bounded ancestor observations; no custom-role authoring or ancestor mutation from an inherited observation. |
| Azure notifications and audit queries | [Notifications](../../src/SecretKit.AzureKeyVault.Management/Notifications/NotificationAdministration.cs), [audit](../../src/SecretKit.AzureKeyVault.Management/Audit/AuditDiagnostics.cs), [tests](../../tests/SecretKit.AzureKeyVault.Management.Tests/) | Selected HTTPS webhook/Event Grid, optional Microsoft Entra webhook authentication fields, and fixed Logs query subsets. Offline tests cover serialization and returned-field validation; sender identity, token/audience validation and event delivery are unverified. Status/configuration is not delivery, audit ingestion or cleanup settlement. Diagnostic-settings CRUD is excluded. |

Azure management's [35-family inventory](../../src/SecretKit.AzureKeyVault.Management/Internal/OperationSupport.cs)
describes supported operations and API revisions. Neither an inventory entry nor
the existence of a conformance collector verifies permissions or qualifies a deployment.

## Azure secret data plane

[AzureKeyVaultClient](../../src/SecretKit.AzureKeyVault/Secrets/AzureKeyVaultClient.cs)
selects stable `2025-07-01` and a host-supplied `TokenCredential`. Its
[native guide](../../src/SecretKit.AzureKeyVault/README.md) and
[tests](../../tests/SecretKit.AzureKeyVault.Tests/) cover common reads/inventory,
SetSecret, exact-version material/metadata, properties, delete/recover with explicit
status checks, deleted-secret metadata, purge, backup and restore.

Consumption rejects disabled/not-yet-valid/expired material; native exact-version
inspection has a different validity contract. Empty tag dictionaries explicitly
clear tags; null omits them. The selected wire policy and controlled readback,
denial, lost-response and cancellation evidence are linked in the
[Azure guide](providers/azure-key-vault.md#metadata-omission-and-empty-tags);
they do not establish live Azure behavior.
SetSecret has no mandatory create-only, version-match or version-targeted support.
Lifecycle acknowledgement does not prove immediate disappearance or readiness.
Azure live data-plane, lifecycle and administration remain unverified. Public,
US Government and China runtime origin syntax is not sovereign-cloud conformance;
management is public-cloud only.

## How to interpret evidence

The [enterprise hardening profile](../internal/compatibility/enterprise-hardening-profile.md)
declares a separate S01-S28 namespace, evidence kinds and G1-G5 owners/triggers.
Its [machine declaration](../internal/compatibility/enterprise-hardening-profile.json)
is not a qualification report. Source/offline, controlled installed, artifact,
native, platform, connected advisory and publication authority remain separately
bound. Controlled/offline evidence cannot claim `nativeQualified`; schema
validity and declared hashes do not establish native effects. Existing local
S01-S16, 17/21-case and integration-quality denominators remain unchanged.

The [shared provider suite](../../tests/SecretKit.ProviderContract.Tests/) uses
actual adapters with controlled responses for authority isolation, ownership,
bounded failures, cancellation and metadata. [Package witnesses](../../tests/SecretKit.Package.Tests/)
exercise exact original archives and isolated consumers. [Demo tests](../../tests/SecretKit.Demo.Tests/)
exercise installed process/HTTP behavior. None substitutes for native effects.

Use the [local-profile ledger](../internal/compatibility/infisical-local-profile.md)
for the distinct 17-case functional and 21-case full native reports and unavailable
binding proofs. Exact source/profile/archive/run bindings matter; an earlier
successful report cannot qualify changed bytes. Historical counts/dates remain
in [development checkpoints](../internal/compatibility/development-checkpoints.md).

Complete permissions, editions, external issuers, SQL backends, replication,
gateway/proxy deployment and Azure effects remain qualification gaps.
On December 12, 2026 the [installed NativeAOT checks](../../eng/verify-aot.sh)
passed offline on Linux x64. The runtime consumer exercised Core, Infisical,
Configuration, Hosting and Hosting.Infisical. The second consumer exercised
Infisical.Management. These checks cover only their selected workflows.
Downstream applications, Azure trimming and the hosted platform matrix
remain separate checks.

Database APIs mean typed Infisical credential-generation/rotation support, not
database connectivity in shipped libraries. No database drivers or ODBC helper
ship; MySQL does not qualify MariaDB. See [database credentials](database-credentials.md).
The broad third-party connection/sync catalog is [removed](connector-scope-decision.md).
Frozen [Infisical research](../internal/providers/infisical-operations.json)
remains `ContractResearchOnly`, not current admission or a delivery promise.
