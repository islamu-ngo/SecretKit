# ADR-007: NSwag wire clients, decoupled hosting and gate-preserving release

Status: Accepted architecture. Records user decisions A1 to A4 of
the pre-release remediation plan and refines the seven-package family in
[ADR-005](ADR-005-enterprise-hardening-contracts.md). This record describes
implemented source and local evidence. It isn't a native, provider, platform
or publication qualification, and it doesn't claim published support.

## Context

The preview carried Refit stubs, a duplicated management `Shape` AST, one
hosting package that bound neutral composition to Infisical, copy-pasted
telemetry and drain code, and `InternalsVisibleTo` friendship from
`SecretKit.Infisical` to its management package. Secret material lived in an
unpinned `char[]` and callback snapshots came from `ArrayPool<T>.Shared`.
Verification and release tooling kept every gate, but through minified
JSON-in-YAML workflows and an exact-JSON workflow lockstep that was hard to
review.

The four decisions below fix those problems without weakening a provider,
supply-chain or candidate gate. Breaking changes are allowed during
development ([AGENTS.md](../../../AGENTS.md)), so no compatibility aliases
were kept. SecretKit targets only the latest provider releases; operators
keep their deployments current. That policy is not a claim that a provider
release or every operation has been qualified.

## Decision

### A1. Official Azure SDKs, documented as non-AOT

`SecretKit.AzureKeyVault`, `SecretKit.AzureKeyVault.Management` and
`SecretKit.Extensions.Hosting.AzureKeyVault` keep the official Azure SDKs, with
`Azure.Monitor.Query.Logs` replacing the deprecated `Azure.Monitor.Query`.
Clients are shared and reused. Per-call operation context travels on the
`HttpMessage` through a policy at `HttpPipelinePosition.PerCall`, so retry,
challenge and credential callbacks never inherit ambient mutation state.

These three packages declare `IsAotCompatible` as `false`. They also cross a
managed-string boundary: the Key Vault SDK takes and returns secret values as
`string`, so `AzureKeyVaultClient` calls `SecretMaterial.Reveal()` before a
write, and the SDK and JSON pipeline may create managed strings or other
temporary buffers that SecretKit can't clear. The package README says so.
`SecretMaterial` custody ends at that boundary.

### A2. Strict internal NSwag wire clients behind hand-written facades

Refit is gone from both Infisical packages. Wire clients and DTOs are
generated at build time by NSwag from repository-owned OpenAPI 3.0.3 contracts
under `eng/openapi/`. The pinned configurations set
`clientClassAccessModifier` and `typeAccessModifier` to `internal`,
`injectHttpClient: true`, `disposeHttpClient: false`,
`generateClientInterfaces: false` and `jsonLibrary: SystemTextJson`. The
client template sends with `HttpCompletionOption.ResponseHeadersRead` and
reads through source-generated `JsonTypeInfo<T>`.

Generated types never appear in public API. Callers use the hand-written
domain clients, such as `InfisicalSecretClient`, `InfisicalInventoryClient`
and `InfisicalDynamicClient`, which keep SecretKit's own policies: origin and
coordinate confinement, bounded time, bytes and pages, no mutation replay,
material custody and truthful uncertainty. The 2026-11-22 ownership amendment
applies. Wire inputs are narrow functional contracts derived reproducibly from
a pinned official release export with recorded provenance. Raw vendor
specifications stay outside the repository pending rights review, and
generation proves nothing about native principal authority, effective policy
or delivery.

### A3. Gate-preserving conformance, CI and release modernization

Duplicated conformance monoliths were consolidated into parameterized TUnit
owners only after old-to-new invariant coverage was shown, keeping all 48
native family contracts and the admission denominators. Workflows are
readable YAML with `.github/scripts/` helpers, SHA-pinned actions,
least-privilege permissions, a `nuget-release` environment that must be
protected on GitHub,
`NuGet/login` OIDC Trusted Publishing and `gh attestation verify` for build
provenance. Bespoke `tools/SecretKit.Release` code is replaced only where
every executable semantic gate has a verified successor: verification lanes
and discovery floors, gate evidence, release authorization, local
qualification, SBOM manifest, cohort binding, 24-hour admission freshness,
the checkpoint journal and 90-day recovery retention.

### A4. Nine packages with decoupled hosting and shared internal source

| Package | `IsAotCompatible` |
|---|---|
| `SecretKit.Core` | `true` |
| `SecretKit.Extensions.Configuration` | `true` |
| `SecretKit.Extensions.Hosting` | `true` |
| `SecretKit.Extensions.Hosting.Infisical` | `true` |
| `SecretKit.Infisical` | `true` |
| `SecretKit.Infisical.Management` | `true` |
| `SecretKit.AzureKeyVault` | `false` |
| `SecretKit.AzureKeyVault.Management` | `false` |
| `SecretKit.Extensions.Hosting.AzureKeyVault` | `false` |

`SecretKit.Extensions.Hosting` is provider-neutral. Infisical and Azure Key
Vault hosting are separate packages. Read-only resilience is opt-in, retries
only `GET` and `HEAD` requests not marked non-idempotent, and never hedges.
Provider-neutral telemetry and HTTP primitives live in nonpackable
source-linked projects under `src/Shared/` (`SecretKit.Telemetry.Internal`,
`SecretKit.Http.Internal`, `SecretKit.Infisical.Internal`), which removed the
`InternalsVisibleTo` friendship.

### Material custody

`SecretMaterial` owns UTF-8 storage allocated with
`GC.AllocateArray<byte>(..., pinned: true)` on the Pinned Object Heap.
`FromText` validates UTF-16 eagerly and `FromUtf8` validates strict UTF-8;
both zero the new buffer on failure. `Use` and `UseUtf8` hand callbacks a
transient pinned snapshot that is zeroed in `finally`, with no
`ArrayPool` rentals. Disposal zeroes the owned buffer.

That is observable custody, not an enclave. Pinning stops the GC from
leaving relocated copies of the owned buffer. It doesn't erase
caller-supplied strings, register or stack spills, TLS and socket buffers,
OS crash dumps or swap, or the values that `Reveal()` and
`ExportCharacters()` hand out with their own lifetimes. The Azure boundary
in A1 is one more place custody ends.

## Evidence and limits

What exists today, from source and local runs:

- The nine project files carry the `IsAotCompatible` values in the table.
  `ArchitectureBoundaryTests` checks the assembly metadata against that same
  set of six.
- `IsAotCompatible` enables analyzer checks; it is not execution evidence.
  Earlier package-only Linux x64 NativeAOT runs exercised Core and the
  Infisical runtime and management packages. Those runs did not cover
  Configuration or either non-Azure Hosting package. Local offline
  executable checks do not establish live or hosted qualification.
- Phase 10 package-only Linux x64 NativeAOT probes exercised all six
  non-Azure packages across separate executables: Runtime login, renewal and
  named read; representative Management serialization and operations;
  mapped Configuration export, Hosting retry, and offline Infisical Hosting
  registration and disposal. These checks do not establish compatibility
  for downstream applications.
- Local nine-package installed qualification and cohort gates passed during
  Phases 8 and 9. Conformance consolidation and workflow modernization passed
  their local gates. Hosted runner observations, `nuget-release` protection,
  OIDC enrollment and actual attestation verification remain unverified.

What stays open:

- **Milestone 1** (source remediation and offline/installed verification)
  requires the full Phase 10 sweep on the integrated tree and recorded
  receipts. This decision record does not close that gate.
- **Milestone 2** is open in full: exact Infisical principal and API proof,
  primary contracts G01 to G05, causal proof producers, all 48 native family
  qualification packets, Azure, Entra and Event Grid delivery, multi-OS
  installed and NativeAOT observations, same-producer candidate upload,
  independent approval, publisher rights and 90-day recovery validation.

Offline success, hashes and generated contracts don't stand in for any of
these. Support claims belong in the
[current preview](../../public/current-preview.md) and
[provider support](../../public/provider-support.md) pages and change only
with actual evidence.

## Consequences

- Infisical packages ship no Refit or ReactiveUI dependencies, and wire
  shape changes come from regenerating functional contracts, not editing
  generated code.
- Azure users accept a non-AOT package and a managed-string boundary in
  exchange for the official SDKs.
- Hosting consumers reference the neutral package plus one provider hosting
  package. The local Infisical profile has five packages; the release family
  has nine.
- Release tooling is easier to read, and no gate was dropped to get there.

## Alternatives rejected

- Raw REST for Azure, ruled out by A1.
- Keeping Refit as a request builder, or exposing generated NSwag DTOs
  publicly.
- `SecureString`, which Microsoft doesn't recommend on modern .NET, and any
  claim of hardware or forensic erasure from managed pinning.
- A public `SecretKit.Internal` package for shared plumbing, or HTTP and JSON
  helpers in BCL-only Core.
- Deleting conformance suites or release gates to meet a size target.
