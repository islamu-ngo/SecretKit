# SecretKit documentation

> **Audience:** Application developers, SDK contributors, operators, and AI agents
> **Status:** Documentation entry point for the development preview
> **Owner:** SecretKit maintainers
> **Last verified:** 2026-11-02 source review of the adoption APIs; verification gates remain separate
> **Source anchors:** [repository contract](../AGENTS.md), [project map](../PROJECTS.md)

**In development. Not ready for production. APIs may change without backward
compatibility.** SecretKit is an unpublished .NET 10 SDK. Implemented APIs,
offline tests, live conformance and release approval are separate claims.

## Use the library

Start with the [developer documentation](public/README.md).

For a runnable first step, use [QuickStart](../samples/QuickStart/). The
[package table and short examples](../README.md) introduce scoped Infisical reads,
`SecretMaterial.Use` / `UseUtf8`, options and keyed hosting registration, and
explicit configuration replacement. The [configuration package guide](../src/SecretKit.Extensions.Configuration/README.md)
explains validated client generations and leases. Onboarding samples live under
`samples/`; package-only qualification harnesses live under `tests/PackageQualification/`.

- **First use:** [getting started](public/getting-started.md), then
  [local package installation](public/local-packages.md).
- **API integration:** [Core contracts](public/core-api.md),
  [provider guides](public/providers/README.md),
  [configuration](public/configuration-and-runtime.md), and
  [authentication and hosting](public/authentication-and-hosting.md).
- **Operate and diagnose:** [security and ownership](public/security-and-ownership.md),
  [troubleshooting](public/troubleshooting.md), and
  [package-only demos](public/demos-and-recovery.md).
- **Check a claim:** [current preview](public/current-preview.md) and
  [provider support](public/provider-support.md), then
  [qualification limits](public/qualification-limitations.md) for licensing,
  missing evidence and publication blockers.
  The [supplemental enterprise hardening profile](internal/compatibility/enterprise-hardening-profile.md)
  separates declared requirements from exact source, installed, native and
  platform evidence without changing historical qualification denominators.
- **Navigate with an AI agent:** [task-to-source map](public/ai-agents.md).

## Contribute to the SDK

Read [CONTRIBUTING.md](../CONTRIBUTING.md), [AGENTS.md](../AGENTS.md), and
[PROJECTS.md](../PROJECTS.md). The [engineering hub](internal/README.md) routes
architecture, runtime contracts, provider inventories, decisions and evidence.
See [ADR-009](internal/adr/ADR-009-capability-ownership.md) for capability boundaries
and the checks required when moving an operation.

The [documentation guide](internal/DOCUMENTATION_GUIDE.md) defines page ownership,
source accuracy, example conventions, maintenance checks and research sources.
It also records the distinction between the current Markdown reference and a
future generated API browser.

## Report a problem

Follow [SECURITY.md](../SECURITY.md) for private vulnerability reports and
[CONTRIBUTING.md](../CONTRIBUTING.md) for ordinary issues. Participation follows
the [Code of Conduct](../CODE_OF_CONDUCT.md). Include the package/version,
sanitized failure category, expected result and reproduction; exclude material,
credentials and confidential coordinates.
