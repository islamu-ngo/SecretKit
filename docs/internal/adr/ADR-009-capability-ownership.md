# ADR-009 — Capability ownership

> **Status** Implemented in the development checkout, pending maintainer acceptance.
> **Owner** SecretKit architecture maintainers.

## Context

Portable reads and inventory have common semantics. ARM administration, provider
sessions, native mutations and recovery depend on specific authority and evidence.
Moving a method can silently change which identity or dispatch record it uses.

## Decision

- Keep the [nine package boundaries](../../../PROJECTS.md). Group contracts,
  validation, projections and tests by capability within their owner. Share pure
  classification and bounded transport helpers through [explicit compile inputs](../../../src/Shared/Shared.props).
  Runtime and management clients never borrow each other's mutable session state.
- One Azure administration root binds the credential, transport, budgets and
  receipt authority. Its five stable properties share this context. Each call
  owns route, cancellation, deadline and dispatch evidence. A facet grants no
  additional permission. Audit retains its separately selected identity.
- Register a single retry owner per named client. Only explicitly read-only
  body-free GET or HEAD requests qualify. Direct callers own the declaration.
  Keep mutation recovery and caller-counted attempts outside this policy.
- Keep independent provider fixtures and installed consumers. Compare the
  evaluated graph, emitted assemblies, public API and approval bindings. Retain
  stable evidence IDs across owner moves and regenerate digests through the
  [Release tool](../../../tools/SecretKit.Release/).

## Consequences

Consumers must [rebuild and migrate](../releases/remediation-migration.md).
New operations require native scope, failure, cancellation, ambiguous-delivery
and disposal tests. A common command dispatcher would erase these differences.
Keep linked inputs small and test every importer. Offline checks cannot establish
native permission, delivery, platform coverage or publication readiness.
