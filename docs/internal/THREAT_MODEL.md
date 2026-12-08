# SecretKit Threat Model (Target State)

> **Status:** Planned — detailed STRIDE analysis lands in Phase 7 of the architecture-quality remediation. This stub exists so documentation links resolve; it is not yet a complete threat model.
> **Owner:** SecretKit security maintainers
> **Source:** ADR-008 (D16), SECURITY.md, docs/public/security-and-ownership.md

## Scope

SecretKit is a library, not a vault, process-isolation boundary or forensic-erasure guarantee. It runs inside the consuming process and depends on host-selected credentials, transports and diagnostics. Threats below are scoped to the library's own behavior; host responsibilities are documented in [security and ownership](../public/security-and-ownership.md).

## Assets

- Secret material (values, credentials, tokens).
- Protected coordinates (project/environment/folder/key, vault/name/version).
- Authority bindings (client instance ↔ `SecretAuthority`).
- Mutation receipts and dispatch evidence.
- Provider authentication state (tokens, proofs).

## Trust boundaries

1. Host application ↔ SecretKit library.
2. SecretKit ↔ provider HTTP/SDK.
3. Runtime identity ↔ management identity.
4. Caller-held receipt ↔ mutation dispatch.
5. Generated input ↔ generated wire code.
6. Host-owned transport/diagnostics ↔ SDK-owned contracts.

## STRIDE summary (target)

| Threat | Mitigation (target) | Status |
| --- | --- | --- |
| Spoofing | Explicit host-selected credentials; no inferred principal; workload identity preferred | Planned |
| Tampering | Constant-time comparison; AEAD with unique nonces; receipts monotonic; no silent replay | Planned |
| Repudiation | Metadata-only audit events (who/what/when/from where/request id); tamper-resistant forwarding | Planned |
| Information disclosure | Byte-buffer material zeroized on dispose; redaction in ToString/JSON/exceptions/telemetry; no secrets in logs | Planned |
| Denial of service | Bounded request/response bytes, timeouts, page/item limits, material maximum, drain bound | Planned |
| Elevation of privilege | Authority-bound references/scopes; per-client receipt ledgers; least-privilege tokens; metadata ≠ value-read permission | Planned |

## Supply chain

Lock files, NuGetAudit, package source mapping, SBOM (SPDX 2.2), author signing and secret scanning in CI; security CA rules and IL2026/IL3050 at error for AOT packages; banned-API list.

## Open work

Detailed per-component STRIDE tables, accepted-risk register and verification evidence are added during Phase 7 (TASK-7.1, TASK-7.10, TASK-7.13, TASK-7.14).
