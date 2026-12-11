<a name="readme-top"></a>

<div align="center">

<img src="assets/images/adopters/ISLAMU/islamu-logo-text-only-v2.png" alt="ISLAMU logo" width="200" />

# ISLAMU SecretKit

**Secrets your .NET application holds on purpose — never by accident.**

.NET 10 libraries for explicit, disposable secret access through Infisical and Azure Key Vault.

**No ambient credentials · No hidden cache · No mutation replay**

> 🚧 **Development preview — not ready for production, not publicly published, and APIs may break.** Local tests and packages do not establish live provider conformance. Read the [current preview](docs/public/current-preview.md) before adopting an operation.

[![Credential-free verification][ci-shield]][ci-link]
[![License][license-shield]][license-link]
[![.NET 10][dotnet-shield]][dotnet-link]
[![Packages][packages-shield]](#packages)
[![Status][status-shield]](#about-secretkit)
[![Last commit][commit-shield]][commit-link]
[![Discord][discord-shield]][discord-link]

[**Quick Start**](#quick-start) · [**Packages**](#packages) · [**Architecture**](#architecture) · [**Provider Support**](#provider-support) · [**Security**](#security-and-ownership) · [**FAQ**](#faq) · [**Documentation**](#documentation-public-guides-vs-internal-contracts) · [**Contributing**](#contributing) · [**License**](#license-and-provenance)

</div>

**TL;DR.** SecretKit is an in-process .NET 10 library family for explicitly selected Infisical and Azure Key Vault access. It gives you owned, disposable secret material, closed failure outcomes and explicit mutation receipts instead of ambient strings. It is a development preview: not production-ready, not published, and live provider conformance is unverified.

## Choose your path

- **Evaluating SecretKit** → [Adoption and value](docs/public/adoption-and-value.md) — what the moat is, what it is not, and honest preview blockers.
- **Integrating SecretKit** → [Quick Start](#quick-start) below, then [getting started](docs/public/getting-started.md).
- **Contributing** → [CONTRIBUTING.md](CONTRIBUTING.md), [PROJECTS.md](PROJECTS.md) and [AGENTS.md](AGENTS.md).

## About SecretKit

### What it is

- A .NET 10 library family for explicit, disposable secret access through Infisical and Azure Key Vault.
- Authority is an instance, not a name; material has an owner; outcomes are closed and material-free.
- A narrow seam between an authorized .NET application and a secret store — not a vault, process-isolation boundary or deployment orchestrator.

### How it works

```text
host-selected credential ─▶ selected provider client ─▶ provider response
                                                     ─▶ owned SecretRead
                                                     ─▶ application use (callback or explicit export)
                                                     ─▶ optional plaintext boundary
```

Most .NET secret access returns a `string` that a DI container copies, a log line formats, an exception retains and process memory keeps with no owner. SecretKit takes the narrower position that authority is an instance and material has an owner:

- **Authority is an instance, not a name.** A `SecretReference` belongs to one client instance by object identity. Matching coordinates do not transfer authority; a replacement client needs new references.
- **Material has an owner.** Successful reads return independently disposable buffers. `Use` / `UseUtf8` lend a temporary snapshot to a callback and clear it when the callback ends; `Reveal` and configuration export deliberately step outside that protection into ordinary managed strings.
- **Outcomes are closed and material-free.** Absence, denial, expiry, cancellation and unavailability stay distinct. `TryGetSecretAsync` returns `null` only for explicit absence; everything else remains a failure.
- **Native semantics survive.** Supported writes, revisions, rotation and administration stay typed and provider-native rather than flattened into a lowest-common-denominator abstraction.
- **Nothing is inferred.** No fallback principal, discovery of administrative identities, material cache, background worker, vendor CLI launch or automatic replay of an uncertain mutation.

The application chooses origin, identity, allowed coordinates and tenant binding. The provider enforces remote permission. SecretKit checks the admitted response and scope of the operation you selected — it does not infer your authorization policy, activate your services or converge your deployment.

SecretKit is deliberately **not** a vault, a process-isolation boundary, a deployment orchestrator or a forensic-erasure guarantee. It is the narrow, explicit seam between an authorized .NET application and a secret store.

The `i-vsd` reading of this design, including why one organization's identity must never authorize another's request, is recorded in [`islamic-value-sensitive-design/`](islamic-value-sensitive-design/workstreams/i-vsd-secretkit-sdk.md).

## ✨ Highlights

- **⏱ A real first run in 30 seconds:** QuickStart uses synthetic in-memory material — no account, no network, no provider writes.
- **🔒 Values that do not leak by accident:** Protected values and coordinates stay out of default formatting, serialization, exceptions and SDK diagnostics.
- **🧾 Failure that stays diagnosable:** Closed status and failure reasons distinguish absence from denial, expiry and unavailability without copying provider payloads.
- **🔌 Composition you opt into:** Registration performs no network I/O; startup admission, health checks, keyed isolation and configuration export are explicit choices.
- **🧩 No umbrella dependency:** Runtime reads need `SecretKit.Infisical` plus Core. Management, configuration and hosting are separate selections.
- **📚 Runnable examples over prose:** Seven onboarding samples plus package-only console, worker and web harnesses for the installed-package path.
- **🔍 Evidence kept separate from claims:** Source, offline, installed-archive, native, platform and publication evidence levels are never conflated.

More on values, tests and greenfield freedom: [Adoption and value](docs/public/adoption-and-value.md), [current preview](docs/public/current-preview.md).

## 🧭 Architecture

Core defines the shared vocabulary. Providers depend inward on Core and preserve native behavior. Composition is optional and never implied by a package reference: dependency direction is always provider → Core, never the reverse. Package ownership is listed in [Packages](#packages).

## 📦 Packages

Nine packages, separately selected. There is no umbrella dependency, and a package reference grants no provider authority.

| Package | Use it for | Depends on |
| --- | --- | --- |
| [SecretKit.Core](src/SecretKit.Core/README.md) | BCL-only reads, outcomes, material ownership and mutation evidence | — |
| [SecretKit.Infisical](src/SecretKit.Infisical/README.md) | Infisical runtime reads, authentication and supported native lifecycle operations | Core |
| [SecretKit.Extensions.Hosting](src/SecretKit.Extensions.Hosting/README.md) | Provider-neutral HTTP pipelines and opt-in read retry | Core |
| [SecretKit.Extensions.Hosting.Infisical](src/SecretKit.Extensions.Hosting.Infisical/README.md) | Options, keyed DI, explicit startup admission and health integration | Core, Hosting, Infisical |
| [SecretKit.Extensions.Configuration](src/SecretKit.Extensions.Configuration/README.md) | Local generations, leased client activation and deliberate configuration export | Core |
| [SecretKit.AzureKeyVault](src/SecretKit.AzureKeyVault/README.md) | Direct Azure Key Vault secret data-plane access | Core |
| [SecretKit.Extensions.Hosting.AzureKeyVault](src/SecretKit.Extensions.Hosting.AzureKeyVault/README.md) | Explicit Azure Key Vault DI registration and local health checks | Core, AzureKeyVault |
| [SecretKit.Infisical.Management](src/SecretKit.Infisical.Management/README.md) | Separately authorized Infisical administration | Infisical |
| [SecretKit.AzureKeyVault.Management](src/SecretKit.AzureKeyVault.Management/README.md) | Separately authorized Azure administration and audit access | Core |

Ordinary Infisical reads need `SecretKit.Infisical` and its Core dependency. Configuration and hosting are independent optional packages; only the Infisical hosting adapter depends on Infisical. Runtime reads never require a management package, and management never substitutes for runtime delivery. Test doubles live in the nonpackable [testing fixture](tests/fixtures/SecretKit.Testing/); they do not add a published package.

- **Target framework:** `net10.0` for every package, test, sample and tool.
- **SDK pin:** `10.0.404` in [`global.json`](global.json), with `latestPatch` roll-forward.
- **Version:** The default is `0.1.0-preview.2` in [`Directory.Build.props`](Directory.Build.props). The [local evaluation profile](docs/internal/local/infisical-runtime.json) selects its five-package integration cohort separately.
- **Trimming / AOT:** Core, Infisical, Infisical.Management, Configuration, Hosting and Hosting.Infisical set `IsAotCompatible`; all three Azure packages remain non-AOT.
- **SBOM:** Every Release `.nupkg` embeds a filtered SPDX 2.2 manifest (`Microsoft.Sbom.Targets 4.1.13`).
- **Publication:** No public NuGet release exists; local packages are the supported evaluation path.
- **HTTP:** `HttpClient`; Infisical wire code generated at build time with NSwag. **Serialization:** System.Text.Json (strict UTF-8 ownership). **Tests:** TUnit with `Microsoft.Testing.Platform`.

A version string, a successful pack or a relocatable feed does not establish an installed or native-qualified candidate. See [local packages](docs/public/local-packages.md) for the exact source, profile, record-bytes and archive-hash binding.

## 🚀 Quick Start

The [QuickStart sample](samples/QuickStart/Program.cs) uses synthetic in-memory material. It requires no account and performs no provider writes. To use a real provider, follow [local package installation](docs/public/local-packages.md) and supply your own authorized identity and trusted origin.

### Make a scoped read

Given an authenticated `InfisicalClient client` and host-selected `string` coordinates, a scoped read needs only:

```csharp
using SecretKit.Infisical;

var scope = client.CreateScope(projectId, environment, folder);
using var read = await scope.GetSecretAsync(key, cancellationToken);
int characterCount = read.Material.Use(static characters => characters.Length);
```

Replace the callback with the operation that needs the material. `Use` and `UseUtf8` borrow a temporary span only for the callback and clear its buffer when the callback finishes. Dispose the read. `Reveal()` and configuration exports create ordinary plaintext strings whose lifetime is outside that protection.

`TryGetSecretAsync` returns `null` only for an explicit absence. Access denial, expiry and unavailable providers remain failures; they are not missing secrets. For explicit branching, `ReadAsync` returns `SecretOutcome<SecretRead>` with `TryGetValue`, `Match`, and `GetValueOrThrow` helpers.

The full first-use walkthrough — checkout preparation, the offline configuration example, identity separation and a complete read fragment with linked deadline — is [getting started](docs/public/getting-started.md).

### Register with a host

Integration fragment: `runtimeOptions` is an `InfisicalRuntimeOptions` containing explicit origin, identity, project and verified lifetime policy. `loadBootstrapMaterialAsync` is a host-provided `Func<CancellationToken, ValueTask<SecretMaterial>>` returning fresh owned material. `services` is your `IServiceCollection`; coordinates come from your host configuration.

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

Startup admission authenticates during host startup and rejects failed admission. Omit it to defer authentication until explicit admission or reader use; registration itself performs no network I/O. Keyed registrations use `AddKeyedSecretKitInfisical(serviceKey, configure)` to keep runtime sessions and scopes separate. Neither path discovers an administrator or silently retries a consumed bootstrap attempt. See [authentication and hosting](docs/public/authentication-and-hosting.md).

### Replace configuration deliberately

Integration fragment: `selections` is an application-created collection of `SecretSelection` entries, and `mappings` contains explicit `SecretConfigurationMapping` entries. Both select known keys; `cancellationToken` comes from the host.

```csharp
using Microsoft.Extensions.Configuration;
using SecretKit.Extensions.Configuration;

using var loader = new SecretSnapshotLoader(selections);
(await loader.RefreshAsync(cancellationToken)).GetValueOrThrow();
using var first = loader.Acquire();
using var export = SecretConfigurationExport.Create(first, mappings);
IConfigurationRoot configuration = new ConfigurationBuilder().Add(export).Build();
using IDisposable configurationLifetime = (IDisposable)configuration;
(await loader.RefreshAsync(cancellationToken)).GetValueOrThrow();
using var next = loader.Acquire();
export.Replace(next);
```

Replacement publishes one complete local dictionary and signals reload. Separate indexer reads can cross generations; use one snapshot handle for coherent multi-key work. Exported strings cannot be erased by disposing the SDK.

For a client that must be validated before activation, use `SecretGenerationCoordinator<TClient>`. The application supplies its validator, stale policy and age bound. `EnableAsync` collects and validates; `Acquire` returns a lease that keeps the client alive through `ExecuteAsync`. Retirement waits for leases. Client activation and configuration export remain separate operations, not a joint transaction.

### Runnable examples

| Sample | Demonstrates |
| --- | --- |
| [QuickStart](samples/QuickStart/) | Scoped reads and callback material access |
| [AspNetCore](samples/AspNetCore/) | Hosting registration and startup admission |
| [Worker](samples/Worker/) | Explicit worker composition |
| [ConfigurationReload](samples/ConfigurationReload/) | Generations and configuration replacement |
| [RuntimeConfiguration](samples/RuntimeConfiguration/) | Detailed consumer policy and ownership scenarios |
| [ProviderAssessment](samples/ProviderAssessment/) | Runtime authority versus administrative visibility |
| [Infisical.OperatorWorkflow](samples/Infisical.OperatorWorkflow/) | Universal Auth, value-free review, receipt-preserving bulk apply and explicit sign-out |

Package installation and recovery harnesses live under [tests/PackageQualification](tests/PackageQualification/) — a console reader/writer, a Generic Host worker and a loopback-only web host — separate from onboarding. Their controlled process and HTTP observations are not native qualification. See [demos and recovery](docs/public/demos-and-recovery.md).

## Provider Support

Implemented subsets are real but incomplete: every row below has controlled offline coverage, live evidence is narrower, and no row grants a caller permission. Authoritative tables, exact source links and per-family limits: [provider support](docs/public/provider-support.md).

- **Infisical:** common reads and selected writes, qualified raw revisions, Universal and proof authentication, token lifetime, organization surface, imports and references, dynamic secrets, SQL rotation. Approval administration, access requests, point-in-time recovery, insights and webhook administration remain `ContractNotEstablished`.
- **Azure Key Vault data plane:** `AzureKeyVaultClient` selects the stable `2025-07-01` API version with a host-supplied `TokenCredential`; covers common reads and inventory, `SetSecret`, exact-version material and metadata, properties, delete/recover, deleted-secret metadata, purge, backup and restore. Consumption rejects disabled, not-yet-valid and expired material.
- **Administration:** separately authorized Infisical projects/access/identities/roles/governance/auth/SQL rotation/gateways and Azure vault/access/networking/roles/notifications/audit. The 35-family Azure management inventory describes supported operations, not granted permissions or live verification.
- **Database credentials:** typed Infisical credential generation and rotation support only. No shipped package contains a database driver or ODBC helper; MySQL support does not qualify MariaDB. See [database credentials](docs/public/database-credentials.md).
- **Evidence levels:** source/offline, installed archive, native, platform/publication — never conflated. Azure live data-plane, lifecycle and administration remain unverified; Azure packages remain non-AOT.

The broad third-party connection and sync catalog is [removed](docs/public/connector-scope-decision.md); native SQL rotation and existing gateway/proxy administration remain. Frozen Infisical research stays `ContractResearchOnly`.

## 🔐 Security and Ownership

**Security at a glance.** Credentials, origin and authority are explicit host choices; installing a package grants no access. SecretKit never launches vendor CLIs or other processes. Dispose owned reads and material; callback spans cannot outlive their callback. Diagnostic classifications exclude secret values, credentials and protected coordinates. Cancellation propagates; mutation receipts retain dispatch evidence and uncertain writes must not be replayed automatically. A local generation is not a remote multi-key transaction, fleet convergence or proof of downstream readiness. Offline success is not live provider, entitlement, platform or production qualification.

Full boundary table, plaintext-boundary reasoning and threat model: [security and resource ownership](docs/public/security-and-ownership.md), [THREAT_MODEL.md](docs/internal/THREAT_MODEL.md), [runtime adoption security contract](docs/internal/RUNTIME_ADOPTION_SECURITY.md).

### FAQ

#### Why use SecretKit when `Infisical.Sdk` and `Azure.Security.KeyVault.Secrets` already exist?

SecretKit is not a generic CRUD wrapper for simple startup settings; its value is workload-dependent — multi-backend self-hosted apps and operator tools (one explicit material-ownership, outcome, redaction and generation-reload discipline, no vendor CLI spawning), Infisical .NET 10 apps (per-call `CancellationToken`, cooperative `OperationTimeout`, injectable `HttpMessageHandler`/private-CA trust, typed auth/dynamic/rotation/import/bulk contracts missing from `Infisical.Sdk` 3.0.4), and live-rotating/high-assurance apps (`SecretSnapshotLoader` and `SecretGenerationCoordinator<TClient>` collect, validate and drain before cutover, with fail-closed guardrails). Details: [SDK assessment](docs/internal/providers/infisical-sdk-assessment.md), [ADR-006](docs/internal/adr/ADR-006-configurator-provisioning-and-credential-sources.md).

#### Does SecretKit eliminate vendor lock-in?

**No.** `SecretKit.Core` abstracts only reads (`ISecretReader`), value-free metadata inventory (`ISecretInventory`), authority-bound references, bounded outcomes and dispatch receipts. Coordinates, writes, dynamic credential leases, rotation, backups and authentication stay provider-native ([ADR-001](docs/internal/adr/ADR-001-capability-aware-secret-sdk.md)). Real-world migrations remain dominated by IAM/RBAC, infrastructure and key/folder topology.

#### Does `SecretMaterial` guarantee secrets never appear as `string`s in process memory?

**No, not today — and not fully even after remediation.** `SecretMaterial` provides logical ownership, disposal gating, default `ToString()`/JSON redaction and explicit reveal boundaries. Phase 7 of the architecture-quality remediation targets zeroized byte buffers (`CryptographicOperations.ZeroMemory`) with pinned storage where feasible, constant-time comparison and redaction verified by tests, but cannot remove managed strings created by provider SDKs or by explicit `Reveal()`/configuration export: `InfisicalClient` decodes JSON values through `.GetString()` before wrapping and `AzureKeyVaultClient` wraps `SecretClient`, whose `KeyVaultSecret.Value` and `SetSecretAsync` require `System.String`. Those wire-edge and export strings remain unavoidable copies whose lifetime the host owns. See [plaintext boundaries](docs/public/security-and-ownership.md#plaintext-is-an-explicit-boundary) and the [threat model](docs/internal/THREAT_MODEL.md).

#### When should a closed-source, Azure-Key-Vault-only team *not* adopt SecretKit today?

If you only need simple startup configuration or basic Key Vault secret CRUD, consider Microsoft's `Azure.Security.KeyVault.Secrets` and `AddAzureKeyVault`. SecretKit excludes Keys, Certificates and Managed HSM. The Azure Hosting adapter registers an explicitly selected client and offers local configuration health checks that do not contact the vault or establish readiness. The Azure packages remain non-AOT, and live Azure verification is open. See [Adoption and value](docs/public/adoption-and-value.md#why-akv-only-closed-source-teams-should-wait-today) and [Azure provider limits](docs/public/providers/azure-key-vault.md#known-preview-limitations-and-gaps).

#### Does SecretKit cover Keys, Certificates, Managed HSM or database drivers?

**No.** SecretKit covers secret values/metadata and provider-native secret lifecycle or credential-generation APIs only. No database driver ships in any package; see [database credentials](docs/public/database-credentials.md).

## Verification

Run from the SecretKit repository root with the SDK pinned in [`global.json`](global.json). Full command matrix, focused inner loops and release-tool lanes: [CONTRIBUTING.md](CONTRIBUTING.md).

```bash
dotnet restore SecretKit.slnx --locked-mode
dotnet build SecretKit.slnx --configuration Release --no-restore
dotnet test --solution SecretKit.slnx --configuration Release --no-build
```

- **Test stack:** TUnit with `Microsoft.Testing.Platform` — not the VSTest runner.
- **Async tests:** Exact event barriers and injected time; never sleeps or timing-dependent polling.
- **Assertions:** Behavior through the public adapter/transport seam and resulting state, never mock call counts.
- **Documentation changes:** Relative-link, formatting and path/command validation instead of product builds.

Skipping a test never manufactures a passing support claim. Missing identities, entitlements, cloud coverage and publisher rights are recorded as open gates, not assumed away.

## 📚 Documentation: Public Guides vs. Internal Contracts

Public pages state implemented behavior for adopters. Internal pages carry architecture, decision records and qualification evidence. When they disagree, the internal contract owns the truth and the public page is repaired.

### Public guides

| Task | Start with |
| --- | --- |
| **Start** | [Getting started](docs/public/getting-started.md), [local packages](docs/public/local-packages.md), [current preview](docs/public/current-preview.md) |
| **Use** | [Core API](docs/public/core-api.md), [Infisical](docs/public/providers/infisical.md), [Azure Key Vault](docs/public/providers/azure-key-vault.md), [Configuration and runtime](docs/public/configuration-and-runtime.md) |
| **Operate** | [Authentication and hosting](docs/public/authentication-and-hosting.md), [Management](docs/public/providers/management.md), [Operations and compatibility](docs/public/operations-and-compatibility.md), [Troubleshooting](docs/public/troubleshooting.md) |
| **Decide** | [Adoption and value](docs/public/adoption-and-value.md), [Provider support](docs/public/provider-support.md), [Scope and orchestration](docs/public/scope-and-orchestration.md), [Connector scope decision](docs/public/connector-scope-decision.md) |
| **Agent work** | [Reading map for AI coding agents](docs/public/ai-agents.md) |

### Internal contracts

Architecture, runtime contracts, ADRs, readiness, qualification evidence, delivery and security surfaces live under [docs/internal/](docs/internal/README.md). Start with [docs/README.md](docs/README.md) and [docs/internal/README.md](docs/internal/README.md).

## Contributing

The immediate priority is [Infisical-first local readiness](docs/internal/INFISICAL_LOCAL_READINESS.md); Azure and selected administration remain retained work.

**Before you invest in a change:**

1. Read the [current preview](docs/public/current-preview.md) and [scope](docs/public/scope-and-orchestration.md) — planned native operations are not all implemented or live-verified.
2. Check the [accepted catalog-removal decision](docs/public/connector-scope-decision.md); third-party connection and sync administration is outside current product scope.
3. Use [issues][issues-link] for ordinary bugs and proposals; discuss package, API, dependency and broad refactor changes first.
4. Report vulnerabilities privately through [SECURITY.md](SECURITY.md), including fixes discovered in forks.
5. Find your change's owner and tests in [PROJECTS.md](PROJECTS.md), then the invariants in [AGENTS.md](AGENTS.md).

Full workflow, verification matrix and PR expectations: [CONTRIBUTING.md](CONTRIBUTING.md).

Keep Core BCL-only, keep provider-native features typed, and preserve explicit identity selection, material ownership, cancellation, bounded responses and mutation uncertainty. Label proposed behavior, implemented subsets, offline evidence and live conformance separately — and never put real credentials, values, sensitive coordinates or personal data in examples, fixtures, logs or attachments.

## Security Disclosure

Report vulnerabilities privately to [security@openislamu.org](mailto:security@openislamu.org). Do not open a public issue or pull request containing an undisclosed vulnerability, and coordinate security fixes from forks through the same channel.

Include the affected package and version or commit; the .NET SDK, OS and provider version where relevant; a minimal reproduction using synthetic material and sanitized coordinates; expected and observed behavior with impact; and whether the evidence comes from a controlled transport or an authorized live provider. Never send real tokens, credentials, secret values, confidential coordinates or personal data.

Maintainers assess the report and coordinate disclosure and a fix where applicable. No response-time SLA or bounty is promised, and this unpublished preview has no stable-release support window or security certification. Test only environments you own or have explicit permission to assess. Full policy: [SECURITY.md](SECURITY.md).

## Contributors

### Core Maintainer

| Amir Akrari |
| :---: |
| <img src="https://github.com/amirakrari.png" width="200px" alt="Amir Akrari" /> |
| <a href="https://github.com/amirakrari"><img src="https://api.iconify.design/devicon:github.svg" width="25px"></a> <a href="https://bsky.app/profile/amirakrari.bsky.social"><img src="https://api.iconify.design/simple-icons:bluesky.svg" width="25px"></a> |

I am deeply grateful to all our amazing contributors.

## Community & Support

Join the ISLAMU community on [Discord][discord-link] and [GitHub Discussions][github-discussions-link]; we follow the [Code of Conduct][code-of-conduct]. Report bugs and proposals via [issues][issues-link] with package, version and a minimal reproduction. Security: [SECURITY.md](SECURITY.md). Contact: [contact@openislamu.org][contact-email]. Privacy: [privacy policy][privacy-policy-link].

**Sponsors:** [monthly][stripe-monthly-link] · [one-time][stripe-oneoff-link] · corporate inquiries [contact@openislamu.org][contact-email]. **In-kind:** GitBook, Sonar Gitar. **Tools:** CodeRabbit, Codecov, Socket.dev, Imgbot, Coverity, SonarQube Cloud. **Thanks to:** .NET, Microsoft.Extensions, Azure SDK for .NET, Infisical, TUnit, GitHub Actions, Shields.io. **Sustainability:** ISLAMU is built by one person on personal time and funds; ISLAMU (ASBL en formation) is becoming the steward.

> Give us a Star ⭐️

## ISLAMU Solutions

SecretKit is part of the [ISLAMU][islamu-org-link] open-source ecosystem, alongside **ISLAMU Event** (self-hostable event discovery and management) and **ISLAMU Configurator** (offline-first software configuration assistant). Event and Configurator are requirements references for this SDK — never imported implementation, and never an implied activation, tenant policy or deployment integration.

- [ISLAMU Event][event-repo-link]: Event Platform & Management System.
- [ISLAMU Configurator][configurator-repo-link]: Universal, Offline-first Software Configuration Assistant.
- [I-VSD][ivsd-repo-link]: Islamic Value Sensitive Design: A Framework for Provider-Mediated Software Solutions
- [SecretKit][secretkit-repo-link]: Unified secret management SDK for .NET
- [ISLAMU Control Plane][control-plane-repo-link]: Open-source operator platform and fleet orchestrator for the ISLAMU self-hosted software family (in development).
- [ISLAMU PaaSKit][paaskit-repo-link]: PaaS adapter library for ISLAMU Control Plane (in development).

## License and Provenance

Released under the [MIT License](LICENSE). Copyright (c) 2026 ISLAMU. Dependencies and generated artifacts retain their own terms; resolved versions, licenses and provenance records live in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). The ISLAMU logo files under `assets/images/adopters/ISLAMU/` carry their own [license](assets/images/adopters/ISLAMU/LICENSE.md): CC BY 4.0, with no trademark rights in the ISLAMU name or logos granted. Contributions must be original material licensable under MIT — SecretKit does not import Event's AGPL license or Configurator's implementation, does not copy vendor code, tests or expressive schemas, and designs from supported public-interface facts with repository-native structure.

## Status & Roadmap

Current implemented boundary and unresolved verification: [current preview](docs/public/current-preview.md). Provider and platform gates: [provider support](docs/public/provider-support.md). Internal roadmap and readiness: [docs/internal/README.md](docs/internal/README.md).

**Where to go next:** [License](#license-and-provenance) · [Security](#security-and-ownership) · [Contributing](#contributing) · [Discord][discord-link] · [Sponsors](#community--support)

---

<div align="right">

[![][back-to-top]][back-to-top-link]

</div>

<!-- LINK GROUP -->

[back-to-top]: https://img.shields.io/badge/-BACK_TO_TOP-151515?style=flat-square
[back-to-top-link]: #readme-top

[ci-link]: https://github.com/islamu-ngo/SecretKit/actions/workflows/verify.yml
[ci-shield]: https://img.shields.io/github/actions/workflow/status/islamu-ngo/SecretKit/verify.yml?branch=main&logo=github&style=flat-square
[license-link]: LICENSE
[license-shield]: https://img.shields.io/github/license/islamu-ngo/SecretKit?color=1BC47D&style=flat-square
[dotnet-link]: https://dotnet.microsoft.com
[dotnet-shield]: https://img.shields.io/badge/.NET-10.0-512BD4?style=flat-square&logo=dotnet&logoColor=white
[packages-shield]: https://img.shields.io/badge/packages-9-0EA5E9?style=flat-square
[status-shield]: https://img.shields.io/badge/status-development_preview-F59E0B?style=flat-square
[commit-link]: https://github.com/islamu-ngo/SecretKit/commits/main
[commit-shield]: https://img.shields.io/github/last-commit/islamu-ngo/SecretKit?style=flat-square
[discord-link]: https://discord.gg/wrkY824Yv5
[discord-shield]: https://img.shields.io/discord/1357505436479131668?color=%237289da&label=Discord&logo=discord&logoColor=%237289da&style=flat-square
[issues-link]: https://github.com/islamu-ngo/SecretKit/issues/new/choose
[github-discussions-link]: https://github.com/islamu-ngo/SecretKit/discussions
[code-of-conduct]: CODE_OF_CONDUCT.md
[contact-email]: mailto:contact@openislamu.org
[privacy-policy-link]: https://openislamu.org/privacy
[islamu-org-link]: https://github.com/islamu-ngo
[event-repo-link]: https://github.com/islamu-ngo/Event
[configurator-repo-link]: https://github.com/islamu-ngo/Configurator
[ivsd-repo-link]: https://github.com/islamu-ngo/Islamic-Value-Sensitive-Design
[secretkit-repo-link]: https://github.com/islamu-ngo/SecretKit
[control-plane-repo-link]: https://github.com/islamu-ngo/Event-Control-Plane
[paaskit-repo-link]: https://github.com/islamu-ngo/PaaSKit

[stripe-monthly-link]: https://donate.stripe.com/bJeeVeesc9kIdpCbMPaR201
[stripe-oneoff-link]: https://donate.stripe.com/14A6oIesc0Oc2KYg35aR200
