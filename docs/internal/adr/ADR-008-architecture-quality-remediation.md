# ADR-008 — Architecture Quality Remediation

> **Status:** Accepted 2026-12-08; implementation in progress. P1.2 verified offline.
> **Owner:** SecretKit architecture maintainer
> **Supersedes:** ADR-007 only in shared-source implementation detail (D1); ADR-007 Azure/NSwag/hosting decisions remain authoritative.
> **Source plan:** `dev/active/architecture-quality-remediation/plan.md` (local, excluded from commits)
> **I-VSD report:** `islamic-value-sensitive-design/workstreams/i-vsd-SecretKit-architecture-quality-remediation.md`

## Context

SecretKit has credible security instincts but accumulated structural duplication and contract ambiguity that make a security-critical library harder to review, test and evolve. The review report (35 findings, F-01..F-35) plus a Senior .NET CTO audit define the target state. Greenfield rules apply: breaking changes are permitted; no compatibility aliases.

## Decisions (D1–D16)

- **D1** Keep nine package identities; consolidate 34 hand-picked `<Compile Include="../Shared/...">` entries into named groups in `src/Shared/Shared.props`; source-hash drift test; ADR-008 supersedes only ADR-007's shared-source detail.
- **D2** Remove portable null-on-absence API (`TryGetSecretAsync`); provider-specific `Absent` only where definitive.
- **D3** One closed error record `SecretError` (Code, Category, IsRetryable, RetryAfter, CorrelationId); remove `SecretStatus`/`SecretFailureReason` from public surface.
- **D4** Serialize Azure mutations per client via `AzureMutationCoordinator`; no process-global receipt table or `AsyncLocal` capture.
- **D5** Keep pinned owned storage; remove pinned transient snapshots; enforce documented maximum (default 1 MiB).
- **D6** Keep typed provider facades; generate operation descriptors; internalize wire/presence models; ≤60 public management types.
- **D7** Generated code is build output, not source: delete tracked `.g.cs`; generate into `$(IntermediateOutputPath)Generated`; CI determinism check.
- **D8** Standard telemetry only: `ActivitySource`/`Meter`; bounded tags; never null `Activity.Current`.
- **D9** Preserve package-root public namespaces; organize internal code by capability folders/namespaces.
- **D10** Verification is tiered, not deleted: add fast architecture/contract/unit tiers, coverage/mutation gates; keep native conformance.
- **D11** Strongly typed domain values; no stringly-typed public/internal contracts; parsing only at boundary adapters returning closed outcomes.
- **D12** Named-argument readability + positional-record modernization via repository-owned Roslyn analyzer `SK0001`–`SK0006` (zero auto-fix for `SK0006` suspected swaps); nominal `required`/`init` records; flag arguments → enums/parameter objects/named factories.
- **D13** Clean-code limits: ≤50 lines/method, ≤300 lines/type (allowlisted), cyclomatic complexity ≤10 (CA1502 at error); no `ForceYielding`, no undocumented broad catches, no service-collection scanning.
- **D14** Security analyzer baseline + banned-API policy: CA security rules at error, IL2026/IL3050 errors for AOT packages, `BannedSymbols.txt`; every suppression justified + allowlisted.
- **D15** Library conventions: NRT, sealed by default, `CancellationToken` last+default, `ConfigureAwait(false)`, `IAsyncDisposable`, `CS1591`, immutable public models, equality/parsing contracts.
- **D16** Secret security architecture: memory zeroization, redaction, crypto, transport, auth, isolation, lifecycle, audit, secure defaults, supply-chain scanning/SBOM/signing.

## Requirements added

REQ-ABS-1/2, REQ-AUTH-1, REQ-MEM-1, REQ-MUT-1, REQ-CON-1, REQ-API-1, REQ-VER-1, REQ-OBS-1, REQ-TYP-1, REQ-READ-1, REQ-SEC-1..12, REQ-CONV-1, REQ-CLEAN-1.

### REQ-AUTH-1 — Implemented and verified offline (P1.2)

`ISecretInventory` requires an instance authority. Infisical scopes are created
only by the public connection factory, which owns both capabilities and validates
coordinates during construction. The old public capability-pair constructor
was removed rather than retained as an alias.

Scoped inspection returns the selected key outcome and completeness from one
successful bounded inventory scan (1–10,000 items). A partial hit can succeed;
omission is `Unknown` even in a complete visible window. Scan failure carries
neither selection nor completeness. No unrelated entries or material are returned.

Offline verification: 40 architecture tests, 30 provider-contract tests, 1,155
Infisical unit tests, 29 selected Infisical conformance tests, and 107 release
admission tests passed. The conformance selection preserved all eight admitted
scoped inspection cases and the scoped-hidden and target-first controls.
Both package-only consumers compiled against a fresh serial Release pack, and
all 11 minimal installed scenarios passed, including scoped inspection in S06.
This is not live provider qualification.

## Phases

0 Guardrails/baseline/contract scaffold → 1 Correctness & security invariants → 2 Structural consolidation → 3 API reduction & semantics → 4 Verification/CI/release discipline → 5 Documentation/assurance/release metadata → 6 Strong typing/readability/clean-code → 7 Security hardening/threat model. Total 73 tasks (TASK-0.1..TASK-7.14). Backward compatibility out of scope (greenfield).

## Consequences

- Public API becomes strongly typed, smaller (≤204 public types target) and closed-error based.
- Analyzer suite (`SK0001`–`SK0006`) and security CA rules become build-breaking.
- Memory model moves toward zeroized byte buffers; managed/wire-edge strings remain documented unavoidable copies.
- A STRIDE threat model (`docs/internal/THREAT_MODEL.md`) becomes a tracked artifact.
- Live/provider/release gates remain with `pre-release-remediation`; this ADR grants no publication authority.

## Related

- Plan: `dev/active/architecture-quality-remediation/plan.md`
- I-VSD: `islamic-value-sensitive-design/workstreams/i-vsd-SecretKit-architecture-quality-remediation.md`
- Review report: `dev/report/secretkit-architecture-quality-review.md`
