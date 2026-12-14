# ADR-010 — Infisical Free prerelease

> **Status** Release policy accepted on 2026-12-13. Publication remains on hold.
> **Owner** SecretKit release maintainers.

## Context

[ADR-007](ADR-007-nswag-decoupled-hosting-and-gate-preserving-release.md) defines
the nine-package release. The [local qualification](ADR-002-infisical-local-qualification.md)
can exercise five packages but supplies no public release authority. An application
using Infisical Free needs evidence for the installed runtime, host and configuration
without requiring Azure or management credentials.

## Decision

Allow exactly one additional public profile, `infisical-free-preview`, for a
prerelease only. Keep `complete-live` and the local qualification separate.
Build all nine packages in one trusted producer run. Select these five original,
unsigned archives without modification.

- `SecretKit.Core`
- `SecretKit.Infisical`
- `SecretKit.Extensions.Configuration`
- `SecretKit.Extensions.Hosting`
- `SecretKit.Extensions.Hosting.Infisical`

The [release tool](../../../tools/SecretKit.Release/ReleaseProfile.cs) embeds the
[reviewed selection](../releases/admission/infisical-free-preview.json). Check it
against the independently retrieved selection and the
[full admission inventory](../releases/admission/infisical.json). Bind the exact
source bytes to the release scope. Verify compiled signatures before projection.
Each selected ID must resolve to its exact implemented member, variants, cases
and prerequisite set. A changed selection requires review of both the producer
and verifier. Counts alone never authorize a release.

The selection spans 14 members, 33 variants and eight prerequisites. For each
deployment scope require separate native operations and live conformance
reports on both Linux x64 and Windows x64 with .NET 10. Each report must
independently account for all 152 case keys.

| Observation | Keys per report | Required evidence |
| --- | ---: | --- |
| `real-provider` | 77 | Actual Free deployment and effective principals with independent evidence for access, denial, lifetime, readback and resource identity as applicable |
| `controlled-fault` | 38 | Installed deterministic cancellation, lost reply or missing provenance paired with a real baseline for that operation |
| `local-refusal` | 37 | Retained terminal state or receipt and no extra dispatch, with a witnessed real lead-in for expiry or prior application |

In a terminal session a lost-response case proves that another send cannot
start. Prove an actual lost reply separately on an eligible controlled path.
Likewise, pair local rejection with a real denied request. Never interrupt a
live login to test uncertainty. Allocate distinct fixtures before effects,
quarantine uncertain writes and require independent cleanup confirmation.
A missing witness or ambiguous clock bound blocks qualification.

## Consequences

Retain every gate in the [publication protocol](../releases/PUBLICATION_PROTOCOL.md),
including separate installation observations on both platforms. Check signing
requirements and rights for each package ID. A required author signature
incompatible with the unsigned originals blocks release. Changing any archive
invalidates its evidence. A feed acknowledgment requires read-only verification
of the repository signer and original bytes before completion. Never replay an
uncertain upload.

The selected support boundary excludes paid features, periodic credentials,
imports, expanded references and other unqualified native capabilities. They
remain subject to security review and regression tests wherever shipped.
This decision authorizes no live operations, publication, or production claims.
