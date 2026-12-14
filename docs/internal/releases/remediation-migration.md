# Architecture remediation migration

> **Audience:** SecretKit preview consumers and SDK adapter authors
> **Status:** Local preview migration, `0.1.0-preview.1` → `0.1.0-preview.2`; not a release announcement
> **Owner:** SecretKit maintainers
> **Last verified:** 2026-12-12, local source and API baseline review
> **Source anchors:** [Core API](../../public/core-api.md), [Management API](../../public/providers/management.md), [project map](../../../PROJECTS.md)

This inventory covers consumer-visible changes in the development preview. The current
[default version](../../../Directory.Build.props) is `0.1.0-preview.2`.
Integration build labels identify local qualification artifacts, not preview
releases. This note does not establish publication or live-provider support.

## Breaking changes within the development preview

Remove `InfisicalRuntimeOptions.OriginalIssuedAt` and `InfisicalRuntimeOptions.ProjectId`
and rebuild every caller. Fresh logins use the actual request start. Keep the
original issuance evidence for supplied tokens. Move project selection to
`CreateScope`, `WithDefaultScope` or a native address. Verify provider grants
for every project used by the identity. Both host samples require `SECRETKIT_KEY`.

Treat `IsAuthenticated` and `EnsureAuthenticatedAsync` as checks of current
local usability. Handle terminal loss by draining work and replacing the runtime
under explicit new authority. Reusing the instance cannot replay login.
See [authentication and hosting](../../public/authentication-and-hosting.md).

Rebuild all consumers. Move the 31 Azure administration calls to
[`admin.Subscriptions`, `admin.Roles`, `admin.Notifications`, `admin.PrivateConnections` or `admin.Vaults`](../../public/providers/management.md#azure-administration).
For example, replace `admin.RecoverVaultAsync(...)` with
`admin.Vaults.RecoverVaultAsync(...)`. Continue to call `admin.PrepareReceipt`
on the same root with the exact scope instance. Preserve existing journal
identifiers. Never reissue an operation to resolve an ambiguous acknowledgement.

For [optional HTTP retries](../../public/authentication-and-hosting.md), remove
stacked handlers. Unmarked requests now get a single attempt from this policy.
Set `SecretKitHttpPipeline.OperationSemanticsKey` to `SecretOperationSemantics.ReadOnly`
only for a body-free GET or HEAD that the host has verified can be repeated.
If in doubt leave it unmarked. Do not retry a mutation to compensate.

The comparison tool accepts no arguments for offline use. The only other form
is exactly `live-infisical` with separate authorization. Incorrect commands fail
without producing measurements.

## Reads, authority and ownership

- **Replace `TryGetSecretAsync` with `ReadAsync`.** Branch on `IsSuccess`, then
  `Error.Code`; dispose a successful `SecretRead`. Only confirmed `Absent`
  should satisfy an optional-absence policy. A selected Azure exact read may
  establish absence when the authenticated response matches the requested
  vault, name and version. An Infisical read returning 404 maps to
  `NotFoundOrInaccessible` (`Unknown` category), not `Absent`. Denial, a
  credential failure, an unrelated 404, or inventory omission is not proof of
  absence. Use `GetSecretAsync` for required reads that should throw on failure.
  See [Core](../../public/core-api.md#read-from-one-authority),
  [Azure](../../public/providers/azure-key-vault.md#common-reads-and-version-semantics)
  and [Infisical](../../public/providers/infisical.md#raw-revision-versus-resolved-material).
- **Bind both capabilities to the selected client.** Custom implementations
  of [`ISecretInventory`](../../../src/SecretKit.Core/Inventory/ISecretInventory.cs)
  now expose `Authority`. Bind inventory scopes to that instance, and read
  references to the selected reader's authority. Equal coordinates do not
  transfer authority; a successful read must retain the exact requested
  reference. Replace direct construction of `InfisicalSecretScope` with
  [`connection.CreateScope(projectId, environment, folder)`](../../../src/SecretKit.Infisical/InfisicalConnection.cs).
  The resulting scope binds read and inventory to the same authority.
  [`InspectAsync`](../../../src/SecretKit.Infisical/Secrets/InfisicalSecretScope.cs)
  returns value-free `Selection` and `IsComplete` from the same bounded scan;
  a complete visible list still does not establish read permission or prove an
  omitted key is absent.
- **Keep Hosting ownership explicit.** `AddInfisicalRuntime(runtime)` borrows
  an application-owned runtime and its client views. It no longer registers
  token-session or token-source aliases; use that runtime's `TokenSession` after
  authentication and dispose the runtime, not the borrowed session separately.
  `AddSecretKitInfisical` / `AddKeyedSecretKitInfisical` instead create a
  container-owned, deferred runtime. Registration does not acquire credentials;
  startup admission and scheduled maintenance are explicit choices. Supplied
  transports remain host-owned. See [registration guidance](../../public/authentication-and-hosting.md#register-without-acquisition)
  and the [DI entry points](../../../src/SecretKit.Extensions.Hosting.Infisical/Registration/InfisicalServiceCollectionExtensions.cs).
- **Move HTTP effect marking out of Core.** If the host used
  `SecretKitRequestOptions.NonIdempotentKey`, use Hosting's
  `SecretKitHttpPipeline.OperationSemanticsKey` with
  `SecretOperationSemantics.MayMutate` instead. A read-only designation is not
  permission to retry; SDK read retry remains opt-in.
  See [operation effects and HTTP retry](../../public/core-api.md#migration-operation-effects-and-http-retry).

## Outcomes and exception handling

Replace `SecretOutcome<T>.Status` and `.Reason` with `IsSuccess` and
`Error.Code`. `SecretError` derives `Category` and `IsRetryable` from its code;
`RetryAfter` is advice, not authorization to replay. `GetValueOrThrow()` still
throws `SecretUnavailableException` for a failed outcome. Catch its new base
`SecretKitException` when handling SDK-defined failures and inspect `Error.Code`.
Keep caller cancellation and programming exceptions separate. For supported
JSON, serialize `caught.Error`, not the exception; the default projection omits
protected correlation and does not carry provider payloads. See
[outcomes and exceptions](../../public/core-api.md#outcomes-and-exceptions) and
the [exception declaration](../../../src/SecretKit.Core/Outcomes/SecretKitException.cs).

## Infisical Management response presence

Replace the old nullable value plus `*Field` or `Has*` companion where those
members were consolidated. For example, given a `ProjectSummary project`
returned by a typed project operation:

```csharp
// Before: presence was on DescriptionField, text on nullable Description.
var field = project.DescriptionField;
string? description = field.IsPresent && !field.IsNull ? project.Description : null;
```

```csharp
// After: report what was observed, without disclosing the description text.
var field = project.Description;
string state = !field.IsPresent ? "omitted"
    : field.IsNull ? "explicit null"
    : field.Value.Length == 0 ? "empty"
    : "populated";
```

Read `field.Value` only in the empty or populated cases. Projecting straight to
nullable text discards the distinction between omission and explicit null.
None of these response states instructs the SDK to update the field.
See the [response declaration](../../../src/SecretKit.Infisical.Management/Projects/Projects.cs),
[field type](../../../src/SecretKit.Infisical.Management/Projects/ProjectFieldVariants.cs),
and [Management presence guide](../../public/providers/management.md#inspecting-protected-returned-fields).

## Request intent and evidence

- Replace string arguments for `AuditSelectors.ActorType` and
  `AuditSelectors.UserAgentType` with `new AuditActorType("identity")` and
  `new AuditUserAgentType("cli")`, substituting the exact selected tokens.
  Returned audit observations continue to preserve provider text.
- Supply a project for proxied services, project role reads and project
  identity inventories. Project privileges also require the identity.
  Supply a name and slug when creating an environment and an explicit role
  when creating an organization identity. Use unpadded UUIDs for project
  templates and their identity assignments.
- Omit an unselected Universal Auth organization slug. Whitespace alone is
  invalid. Replace shortened or octal IPv4 literals with four decimal octets.
  Remove address brackets, zone identifiers and signed CIDR prefixes.
  Remote SPIFFE bundles require absolute HTTPS URLs without user information
  or fragments. Azure policy changes accept at most 16 policies per request.

- Replace the optional argument lists on `CreateProject` and `ProjectCreateTarget`
  with `ProjectCreation`. Pass `ProjectUpdate` to `UpdateProject` and
  `ProjectUpdateTarget`. SQL rotation `Delete` and `DeletionTarget` now accept
  `SqlRotationDeletion` for all three database families. Preserve omitted
  values when migrating an independent approval. See the
  [management guide](../../public/providers/management.md).
- Construct `SecretCapabilityEvidence` and `SecretGenerationObservation` with
  property initializers. Check the [Core](../../../src/SecretKit.Core/PublicAPI.Unshipped.txt)
  and [Configuration](../../../src/SecretKit.Extensions.Configuration/PublicAPI.Unshipped.txt)
  baselines for required fields and defaults.
- For recursive inventory, pass `traversal: InfisicalInventoryTraversal.Recursive`
  and read `Traversal`. Direct-folder selection remains the default. Use
  canonical project, environment and key segments when constructing a scope.
- Replace bulk reminder booleans with `clearReminder` and the applicable
  `InfisicalReminderClearFields` bits. For validation rules pass `clear`
  with `InfisicalValidationClearFields`. Use the profile-specific
  `NativeGatewayClear`, `NativeDefinitionClear`, `NativeMongoClear`,
  `NativeTailscaleKeySettings` and `NativeKubernetesRoleScope` choices
  where applicable. Review each [Infisical signature](../../../src/SecretKit.Infisical/PublicAPI.Unshipped.txt)
  before replacing a positional call.
- Azure management vault settings use `VaultAuthorization`,
  `VaultPurgeProtection` and `VaultPublicNetworkAccess`. Omit a nullable
  patch field to leave its setting unchanged. A patch cannot disable
  purge protection. Use canonical bare vault origins.
- For Infisical Kubernetes authentication configuration, use
  `KubernetesCertificateVerification.Required` or `.Disabled` for the
  provider-side choice. Omission preserves an unspecified setting.
  This does not change the SDK's own server certificate checks.

The [verification commands](../../../PROJECTS.md#commands) separate source
tests, installed-package checks and offline native execution. Rebuild and
requalify each new archive. Historical package observations do not transfer
to changed bytes.

## Local Infisical verification

Rebuild the conformance host and installed consumer together. The
[private launch protocol](../compatibility/infisical-local-profile.md) now
requires a second stdin frame in supplied-token mode and a `suppliedRun`
field in every child report. Keep older checkpoints for manual reconciliation.
Never reuse them to authorize cleanup or repeat a write.
After a confirmed create, an unresolved same-key update now leaves the fixture
in place. Reconcile the original update and ownership before manual cleanup.
Child exit alone cannot establish the outcome.

## What stays the same

- **Public namespace ownership.** Keep imports for retained APIs, including
  conventional DI extensions in `Microsoft.Extensions.DependencyInjection`.
  Capability namespaces and generated wire/descriptor types are implementation
  details. Keep using typed Management factories; there is no blanket rename,
  required facade reshuffle, or public type-count target.
  See the [package map](../../../PROJECTS.md#package-and-test-owners).
- **Receipts and material custody.** Keep a fresh, operation-specific receipt
  before a native mutation. It remains evidence for the exact target and
  attempt, not an idempotency key. Cancellation is not rollback and an
  uncertain dispatch must not be replayed as a diagnostic. Dispose successful
  reads, material copies and generation handles with their respective owners.
  Explicit string exports still outlive SDK disposal. The material allocation
  change does not transfer custody: Core now enforces a 1 MiB UTF-8 limit per
  material owner, with tighter provider limits possible.
  See [mutation receipts](../../public/core-api.md#mutation-receipts),
  [material ownership](../../public/core-api.md#material-and-read-ownership),
  and [generation ownership](../../public/configuration-and-runtime.md#pin-one-generation-then-release-each-owner).
