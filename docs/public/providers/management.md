# Provider administration and audit

> **Audience:** Administrators, .NET developers, and AI coding assistants
> **Status:** Retained implemented subsets; in development, not ready for production
> **Owner:** SecretKit maintainers
> **Last verified:** 2026-10-25, source inspection at `e6fe6b864420d9c8035395fa6c70a9c4ab1e67dd`; not a native qualification run
> **SQL lifecycle boundary review:** 2026-11-06, source and controlled offline verification
> **Source anchors:** [Infisical management](../../../src/SecretKit.Infisical.Management/), [Azure management](../../../src/SecretKit.AzureKeyVault.Management/), focused evidence below

Management packages are optional. They do not grant administration rights,
select an application's runtime identity, or prove that runtime reads work.
Select administrative and monitoring credentials explicitly; retain mutation
receipts before dispatch. Runtime lifecycle remains native:
[Infisical](infisical.md) and [Azure secret data plane](azure-key-vault.md).

## Infisical administration

The [interactive operator example](../interactive-hosts.md) reads
`ProjectSummary.AutoCapitalization` through explicitly selected Management
authority. Omitted/null/false/true remain distinct; unknown required policy
blocks that host's automatic apply. Canonical key review and rotation checks
are host policy, not hidden runtime Management calls. Neither this setting nor
an admin inventory proves intended-identity delivery, CAS or a rotation lock.

All types in this section are in `SecretKit.Infisical.Management`.
`ManagementTransport(Uri origin, InfisicalNetworkOptions? network = null)`
selects the shared fixed-origin safe or explicit host-controlled binding.
The host disposes the transport; `ManagementClient(transport, timeProvider: null)`
does not dispose it. Safe mode requires HTTPS except explicit loopback
development HTTP. An explicit host-controlled pipeline accepts fixed HTTP(S)
origins under the host's chosen transport policy.
Factory body construction is bounded to 64 KiB. Execution independently selects
`MaximumRequestBytes` and `MaximumResponseBytes`, each defaulting to 1 MiB and
permitting 1 KiB..16 MiB; the execution limit cannot enlarge factory capacity.
`OperationTimeout` defaults to 30 seconds, positive and at most one minute,
covering credentials through publication with a monotonic cooperative budget.
Caller cancellation takes precedence; arbitrary host callbacks must cooperate.
Deadline expiry does not prove no effect or authorize replay. See
[implementation](../../../src/SecretKit.Infisical.Management/Execution/ManagementClient.cs)
and [network options](../../../src/SecretKit.Infisical/Transport/InfisicalNetworkOptions.cs).

Named static factories construct disposable `ManagementRequest<T>` objects;
there is no public arbitrary HTTP/JSON executor.

For project creation, supply a [ProjectCreation](../../../src/SecretKit.Infisical.Management/Projects/ProjectChanges.cs)
with constructor arguments `name` and `slug`. Default environments are enabled and deletion protection
is disabled unless you explicitly change them. A `ProjectUpdate` must specify
at least one field. An omitted `SecretDetectionIgnoreValues` leaves the list
alone. An empty list clears it.

For PostgreSQL, MySQL and SQL Server rotation deletion, use
[`SqlRotationDeletion`](../../../src/SecretKit.Infisical.Management/Rotations/SqlRotationDeletion.cs).
Each of `DeleteSecrets` and `RevokeGeneratedCredentials` can be omitted, true
or false. The default omits both. Construct the approval target from the
host's independently approved settings. Every choice must match the request.

For `ReadAudit` and `AuditReadTarget`, use the same independently selected
project, time window, page and filters. For example, pass
`new AuditSelectors(actorType: new AuditActorType("identity"), userAgentType: new AuditUserAgentType("cli"))`.
The [selector types](../../../src/SecretKit.Infisical.Management/Audit/AuditSelectors.cs)
accept exact, case-sensitive provider tokens. Omit an optional selector with
`null`. Exchanging the actor and user-agent types is a compile-time error.

For identity authentication, supply dotted decimal IPv4 or an unbracketed
IPv6 address without a zone identifier. An optional CIDR prefix uses unsigned
decimal digits. Supply a well-formed absolute HTTPS URL for a remote SPIFFE
bundle. Omit user information and fragments. The host still controls which
bundle endpoints it trusts.

`ProjectOperations.ListProjects` requires the native `totalCount` response
field. Its inventory is complete only when that count equals the returned row
count; a larger count leaves `IsComplete` false. Missing, malformed or
contradictory counts return `Unknown`. Completion describes the selected
credential's visible inventory, not access to every project in the organization.
A creation acknowledgement with a blank project ID is rejected; its receipt
remains `PossiblyDispatched`.

1. Select `ManagementAuthority(client.Authority, administrativeTokens,
   organizationId, projectId: null)`. Null project means exact organization
   scope, not a wildcard for every project.
2. Construct the request through the appropriate factory below.
3. In trusted host code, call `authority.IssueGrant(request.OperationId,
   independentTarget)`. Build the target from independently approved inputs or
   that family's target helper, not by copying an untrusted request's `Target`.
4. For mutations, retain `client.CreateReceipt(request)` before awaiting.
5. Call `client.ExecuteAsync(request, authority, grant, receipt,
   cancellationToken)`; omit receipt for reads. Dispose the request and any
   disposable result.

Client, authority issuer, operation and exact target must match before token
acquisition. Grants assert local trusted intent, not provider membership or
effective permission. Some targets encode query/body choices as well as IDs;
use the factory's matching target helper instead of reducing them to a resource
ID. Implicit-scope server responses are not token-to-organization attestation.
For `ListOrganizationIdentityMemberships`, independently approve the organization,
offset, limit, search (including omission versus empty), order column and direction
through `OrganizationIdentityMembershipListTarget`. A coordinate-only grant or
any changed selector is rejected before token acquisition; this binds local intent,
not the remote token's principal or permissions.
Sources: [authorization](../../../src/SecretKit.Infisical.Management/Authorization/ManagementAuthorization.cs),
[request ownership](../../../src/SecretKit.Infisical.Management/Execution/ManagementContracts.cs),
[executor](../../../src/SecretKit.Infisical.Management/Execution/ManagementClient.cs).

### Inspecting protected returned fields

Authentication results preserve the actual returned trusted-IP, bound-claim,
OIDC claim-mapping and LDAP allowed-field JSON, including omitted versus
explicitly null fields. Inspect presence directly via `ProjectField<T>.IsPresent`
and `ProjectField<T>.IsNull` before accessing its value. Returned fields do not
establish effective network policy, issuer acceptance or permission.

For example, `ProjectSummary.AutoCapitalization` has four possible observations:

| Returned field | What the caller can conclude |
|---|---|
| `!field.IsPresent` | The response did not include the setting. Do not assume a default. |
| `field.IsNull` | The response included an explicit null, not `false`. |
| `field.Value` is `false` or `true` | The response supplied that value. Read `Value` only after ruling out omission and null. |

These are readback states, not instructions to clear or update a setting. For
collection fields that support presence, a present empty list likewise differs
from an omitted list: only the former tells you the response included zero items.

When migrating from the earlier preview, use `project.Description` in place of
`project.DescriptionField`. `Description` is now the presence-aware property, not
a nullable string. After checking `IsPresent` and ruling out `IsNull`,
`Description.Value` returns the text, including an empty string if one was returned.

Authentication numeric responses use `ManagementNumber`. Optional fields use
`ManagementNumber?`: omission is absent, explicit JSON null is rejected, and zero
is a present number. Required issuance lifetimes and lockout counts still reject
omission. SPIFFE HTTPS bundle refresh hints remain required; static bundles have
no refresh hint. Universal/Token Auth numbers retain their nonnegative rule;
workload, cloud and external response numbers retain signed acceptance. Request
types and their validation bounds are unchanged.

`Export()` explicitly returns the exact original JSON token, including its
fractional digits and exponent spelling. The token is detached from the response
document and bounded by the selected response byte budget. `GetInt64()` succeeds
only for integral values in the signed 64-bit range. `GetDecimal()` succeeds only
for exactly representable decimals: overflow, nonzero underflow and precision
rounding throw `OverflowException`. `TryGetInt64` and `TryGetDecimal` return false
for those failures without changing the retained token. Very large exponents are
inspected without expanding powers of ten.

The default `ManagementNumber` has `IsInitialized == false`; it is not zero.
Its try-access methods return false, and checked access or export throws
`InvalidOperationException`. Default formatting and JSON serialization disclose
no numeric token. There are no implicit numeric conversions or approximate
equality operators. Use explicit checked access before arithmetic or comparison;
explicit exports are ordinary managed strings that cannot be securely erased.
These parser guarantees do not establish native authentication qualification.

Permission summaries expose protected condition snapshots. Explicit
`Conditions.Value.Export()` returns ordinary JSON; default serialization and
formatting do not disclose its contents. These snapshots preserve provider data
without interpreting unconstrained predicates or evaluating access.
Managed snapshots and explicit exports cannot be securely erased.

Dispose TLS-certificate results to clear their owned encrypted-CA JSON and any
returned plaintext CA material. `EncryptedCaCertificate` retains ciphertext JSON,
not a native fingerprint or trust decision. Live authentication and permission
qualification remain separate from these parser and ownership contracts.

### Example: an explicitly authorized group creation

This integration function accepts already approved organization/name/slug and
the explicitly selected organization-scoped authority. The caller owns
`client`, `authority` and token source. It retains the receipt before invoking
this function so cancellation cannot hide dispatch evidence.

```csharp
using System.Threading;
using System.Threading.Tasks;
using SecretKit.Core;
using SecretKit.Infisical.Management;

static ValueTask<SecretOutcome<GroupMetadata>> ExecuteGroupCreationAsync(
    ManagementClient client, ManagementAuthority authority,
    ManagementRequest<GroupMetadata> request, ManagementReceipt receipt,
    string approvedOrganization, string approvedName, string approvedSlug,
    CancellationToken deadline)
{
    var target = ScopedAccessOperations.GroupCreationTarget(
        approvedOrganization, approvedName, approvedSlug);
    var grant = authority.IssueGrant(request.OperationId, target);
    return client.ExecuteAsync(request, authority, grant, receipt, deadline);
}
```

At the trusted call site, construct `request` with
`ScopedAccessOperations.CreateGroup(approvedOrganization, approvedName,
approvedSlug)` and `receipt` with `client.CreateReceipt(request)`; keep the
request alive until the await completes, then dispose it. Approved inputs must
come from host policy, not be echoed from an untrusted request.

Disposable Kubernetes, LDAP, SPIFFE and TLS-certificate configuration inputs
serialize or copy their owned material under the same lock used by disposal.
Disposal between approval-target construction and request construction may
reject the latter; no partially built request is returned. Once construction
succeeds, the request owns its payload independently of the input. Dispose
both the input and the request at their respective lifetime boundaries.

### Retained factory owner map

Methods here construct requests; `ManagementClient.ExecuteAsync` sends them.
The linked source defines exact optional input and protected result variants.
This map includes retained families beyond the basic operation-coverage registry.

| Family | Factory owner / real methods | Constraints and meaning |
| --- | --- | --- |
| Projects, environments, tags, role inventory | [ProjectOperations](../../../src/SecretKit.Infisical.Management/Projects/Projects.cs): `ListProjects`, `GetProject`, `GetProjectBySlug`, `CreateProject`, `UpdateProject`, `DeleteProject`; environment create/get/by-slug/update/delete/restore; tag list/get/by-slug/create/update/delete; `ListProjectRoles` | Explicit organization/project/selector; typed project field variants, not arbitrary settings. Native environment/tag runtime counterparts also exist. |
| Project templates | [ProjectTemplateOperations](../../../src/SecretKit.Infisical.Management/Projects/ProjectTemplates.cs): `ListProjectTemplates`, `GetProjectTemplate`, `CreateProjectTemplate`, `UpdateProjectTemplate`, `DeleteProjectTemplate` | [Typed configuration](../../../src/SecretKit.Infisical.Management/Projects/ProjectTemplateConfiguration.cs) for roles, conditions, environments and principals; omission is not arbitrary JSON. |
| Identity CRUD and organization metadata | [IdentityOperations](../../../src/SecretKit.Infisical.Management/Identities/Identities.cs): organization/project identity list/get/create/update/delete; `GetSelectedIdentityOrganization` | Organization metadata does not bind a supplied bearer token to a principal. |
| Identity discovery | [IdentitySearchOperations](../../../src/SecretKit.Infisical.Management/Identities/IdentitySearch.cs): `SearchIdentities`, `CountIdentities` | Typed filters/order/scope; query choices participate in intent targets. |
| Identity templates | [IdentityTemplateOperations](../../../src/SecretKit.Infisical.Management/Identities/IdentityTemplates.cs): list/search/get/create/update/delete, usage get/delete; [variant factories](../../../src/SecretKit.Infisical.Management/Identities/IdentityTemplateVariants.cs): `CreateLdapIdentityTemplate`, `CreateKubernetesIdentityTemplate`, `UpdateIdentityTemplateConfiguration`, `DeleteIdentityTemplateUsages` | OIDC, LDAP and Kubernetes typed subsets; configuration is not a login proof or deployment witness. |
| Universal/Token Auth administration | [IdentityAuthenticationOperations](../../../src/SecretKit.Infisical.Management/Identities/IdentityAuthentication.cs): attach/update/get/delete auth configuration; Universal client-secret create/list/get/revoke and lockout clear; Token Auth `CreateToken`, `ListTokens`, `GetToken`, `RenameToken`, `RevokeToken` | Dispose returned credential creations. Configuration/metadata is separate from runtime login, lifetime evidence and fresh-read revocation checks. |
| Cloud authentication configuration | [CloudIdentityAuthenticationOperations](../../../src/SecretKit.Infisical.Management/Identities/CloudIdentityAuthentication.cs): `AttachAwsAuth`, `UpdateAwsAuth`, `GetAwsAuth`, `DeleteAwsAuth` and corresponding Azure/GCP/AliCloud methods | Host-selected configuration only; no cloud credential acquisition. |
| Workload authentication configuration | [WorkloadIdentityAuthenticationOperations](../../../src/SecretKit.Infisical.Management/Identities/WorkloadIdentityAuthentication.cs): attach/update/get/delete JWT, OIDC and Kubernetes auth | Typed settings; no token discovery, signing or inferred principal. |
| External authentication configuration | [ExternalIdentityAuthenticationOperations](../../../src/SecretKit.Infisical.Management/Identities/ExternalIdentityAuthentication.cs): attach/update/get/delete LDAP, OCI, SPIFFE and TLS-certificate auth; `ClearLdapAuthLockouts`, `RefreshSpiffeBundle` | Dispose protected input/results where declared; issuer and certificate acceptance require native evidence. |
| Groups, candidates, organization roles | [ScopedAccessOperations](../../../src/SecretKit.Infisical.Management/Access/ScopedAccessOperations.cs): group CRUD; group member/project/identity/user lists; add/remove identity/user; `AvailableGroups`, `AvailableIdentities`; organization role list/get/by-slug/delete | Explicit selectors and independent target helpers; visibility is not effective access. |
| Memberships and role assignment | [MembershipOperations](../../../src/SecretKit.Infisical.Management/Access/Memberships.cs): project identity/group and organization group operations; [ProjectMembershipOperations](../../../src/SecretKit.Infisical.Management/Projects/ProjectMemberships.cs): list, role update, username inspect, candidate/identity membership lists | Preserve typed permanent/temporary role variants and exact principal selection. |
| Organization user/identity memberships | [OrganizationMembershipOperations](../../../src/SecretKit.Infisical.Management/Access/OrganizationMemberships.cs): list/update/delete; [OrganizationIdentityMembershipOperations](../../../src/SecretKit.Infisical.Management/Identities/OrganizationIdentityMemberships.cs): `ListOrganizationIdentityMemberships` | Returned metadata is protected; organization and project scopes are distinct. |
| Bulk membership mutations | [MembershipMutationOperations](../../../src/SecretKit.Infisical.Management/Access/MembershipMutations.cs): `InviteProjectMembers`, `RemoveProjectMembers`, `DeleteOrganizationMemberships` | Typed principal batches and intent targets, not a general bulk executor. |
| Role writes | [RoleChangeOperations](../../../src/SecretKit.Infisical.Management/Access/RoleChanges.cs): organization/project create/update role | Typed [permission changes](../../../src/SecretKit.Infisical.Management/Access/), not a grant to the executing identity. |
| Project role reads/deletion | [ProjectOperations](../../../src/SecretKit.Infisical.Management/Projects/Projects.cs): `ListProjectRoles`, `GetProjectRole`, `GetProjectRoleBySlug`, `DeleteProjectRole` | Explicit project/role selector; distinct from organization role factories and role create/update. |
| Identity privileges | [IdentityPrivilegeOperations](../../../src/SecretKit.Infisical.Management/Identities/IdentityPrivileges.cs): project list/get/delete; [IdentityPrivilegeChangeOperations](../../../src/SecretKit.Infisical.Management/Identities/IdentityPrivilegeChanges.cs): project create/update/by-slug and permanent/temporary legacy writes; [LegacyIdentityPrivilegeOperations](../../../src/SecretKit.Infisical.Management/Identities/LegacyIdentityPrivileges.cs): legacy list/get/delete | Distinct native contracts and typed lifetimes; no compatibility facade. |
| Audit settings and audit rows | [GovernanceOperations](../../../src/SecretKit.Infisical.Management/Audit/GovernanceOperations.cs): `GetOrganizationAuditSettings`, `SetOrganizationAuditSettings`, project equivalents, `ReadAudit` | Exact class settings, typed selectors, bounded window/page. Inspect each `AuditRow` outcome; GET settings alone is not evidence that operations were logged or an identity has effective rights. |
| Sharing | [SharingOperations](../../../src/SecretKit.Infisical.Management/Audit/SharingOperations.cs): `ListShares`, `GetShare`, `CreateShare`, `DeleteShare`, `AccessShare` | Dispose created-share/material results. Access can have native effects and is not an ordinary Core read. |
| Project connection metadata | [ProjectConnectionOperations](../../../src/SecretKit.Infisical.Management/Projects/ProjectConnections.cs): `ListAuthorizations`, `ListIntegrations` | Retained metadata only; not the removed third-party connection/sync catalog or destination-access proof. |
| PostgreSQL rotation configuration | [PostgresSecretRotationOperations](../../../src/SecretKit.Infisical.Management/Rotations/PostgresSecretRotations.cs): `List`, `Get`, `GetByName`, `Create`, `Update`, `Delete`, `Move`, `CheckCredentials`, `GetGeneratedCredentials`, `ListPostgresSubset`, `PostgresOptionsSubset` | Native `postgres-credentials` API; explicit existing connection, protected parameters and disposable generated results. |
| MySQL rotation configuration | [MySqlSecretRotationOperations](../../../src/SecretKit.Infisical.Management/Rotations/MySqlSecretRotations.cs): corresponding CRUD/move/check/generated methods, `ListMySqlSubset`, `MySqlOptionsSubset` | Native MySQL API support, not MariaDB qualification or a shipped database driver. |
| SQL Server rotation configuration | [MsSqlSecretRotationOperations](../../../src/SecretKit.Infisical.Management/Rotations/MsSqlSecretRotations.cs): corresponding CRUD/move/check/generated methods, `ListMsSqlSubset`, `MsSqlOptionsSubset` | Native `mssql-credentials` API; no ODBC/SQL client implementation. |
| Shared SQL rotation models | [SqlSecretRotationModels](../../../src/SecretKit.Infisical.Management/Rotations/): `SqlRotationParameters`, `SqlSecretRotationCreation`, `SqlSecretRotationUpdate`, `SqlSecretRotationMove`, `SqlSecretRotationSummary`, `SqlSecretRotationList`, `SqlGeneratedCredential(s)`, `SqlSecretRotationOption(s)`, `SqlCredentialCheckAcknowledgement`; value types in [SqlSecretRotationShared](../../../src/SecretKit.Infisical.Management/Rotations/SqlSecretRotationShared.cs) | One model set for all three families. Every response object rejects unlisted members, and fixed `type`/connection discriminators bind each result to the family that requested it. |
| Gateway administration | [GatewayAdministrationOperations](../../../src/SecretKit.Infisical.Management/Gateways/GatewayAdministration.cs): `Create`, `Get`, `Update`, `GenerateEnrollmentToken` | Dispose enrollment tokens; metadata does not prove agent deployment or connectivity. |
| Proxied services | [ProxiedServiceAdministrationOperations](../../../src/SecretKit.Infisical.Management/Gateways/ProxiedServiceAdministration.cs): `List`, `Create`, `Get`, `GetByName`, `Update`, `Delete` | Existing typed gateway/proxy subset, not arbitrary service execution. |

SQL credential checks are effectful requests requiring management receipts.
Their selected native empty 204 acknowledgement is supported; an empty response
does not authorize success for unrelated operations. Delete flags preserve
omitted/false/true distinctions. Configuration deletion or credential metadata
does not independently prove SQL revocation or consumer convergence. Trigger,
automatic enablement and progress remain on `InfisicalRotationClient`, with
different receipts.
The runtime client's shared dynamic-lease and definition lifecycle is local to
that exact `InfisicalDynamicClient`. Management configuration changes do not
settle another client's receipts or synchronize its held material. Applications
coordinate separately selected administrative actions and runtime recovery.
See [dynamic lifecycle and rotation ownership](infisical.md#dynamic-definitions-are-broader-than-credential-acquisition)
before treating configuration deletion as credential or database-session cleanup.

### Results and evidence

`ManagementPage<T>` exposes `Items`, `IsComplete`, `NextOffset`; inspect them
instead of treating a bounded page as complete inventory. A mutation receipt
belongs to one immutable request and client. Pre-dispatch rejection/cancellation
leaves `NotDispatched`; uncertainty after dispatch remains `PossiblyDispatched`.
`Applied` means a validated native success projection, not downstream delivery.
There is no automatic replay or rollback.

Cancellation is rechecked after asynchronous completion and before failure
returns, including an unsuccessful token acquisition. A validated response keeps
its known receipt even when cancellation prevents returning the result; owned
material that cannot be returned is disposed. Cancellation does not undo a remote
effect.

Counted pages reject contradictions between the returned item count, selected
offset/limit and response total. An empty page at or beyond the total is complete;
a short page before the reported end is not consistent success. Counts describe
one response, not a stable snapshot across successive requests.

Start with [ManagementBoundaryTests](../../../tests/SecretKit.Infisical.Management.Tests/Transport/ManagementBoundaryTests.cs)
for exact grants, scope and retired-route rejection,
[PostgresSecretRotationTests](../../../tests/SecretKit.Infisical.Management.Tests/Rotations/Sql/PostgresSecretRotationTests.cs)
for SQL configuration/check boundaries, and the
[family test directory](../../../tests/SecretKit.Infisical.Management.Tests/)
for auth, memberships, governance and gateway variants. Event-stream
payload/lifetime/resume contracts, omitted native variants, entitlements and
downstream effects remain gaps. Broad third-party app-connection/sync
administration is outside current scope.

## Azure administration

Types here belong to `SecretKit.AzureKeyVault.Management`, not the data-plane
namespace. Construct
`VaultAdministration(administrativeCredential, transport,
maximumResponseBytes: 1024 * 1024, timeout: null, timeProvider: null)`.
The credential and `HttpPipelineTransport` remain host-owned. The default
operation deadline is 30 seconds; explicit deadlines must be positive and at
most two minutes. Response budgets permit 1 KiB..16 MiB.

Use one `VaultAdministration` instance (`admin`) per selected authority. The five
properties below are stable objects on that root. For example, call
`admin.Vaults.RecoverVaultAsync(...)` and prepare its receipt with
`admin.PrepareReceipt(...)`. A receipt cannot move to another root, even if it
shares the credential. Cancellation after claim can consume a receipt with
`NotDispatched` evidence. After possible dispatch, reconcile against independent
provider observations before deciding how to proceed. Never replay on timeout.

Typed scopes form explicit coordinates:
`SubscriptionScope(Guid)` -> `ResourceGroupScope(subscription, name)` ->
`VaultScope(group, name)`. Deleted vault, private connection, role assignment,
role definition and notification operations use their dedicated scopes.
`VaultScope.ExportResourceId()` is an explicit plaintext export.

| Family / source owner | `VaultAdministration` property methods | Implemented boundary |
| --- | --- | --- |
| [`admin.Subscriptions`](../../../src/SecretKit.AzureKeyVault.Management/Subscriptions/SubscriptionAdministration.cs) | `ListSubscriptionsAsync` | Bounded discovery under the administrative identity. Visibility does not grant vault access. |
| [`admin.Vaults`](../../../src/SecretKit.AzureKeyVault.Management/Vaults/VaultOperations.cs) | `CreateOrUpdateVaultAsync`, `RecoverVaultAsync`, `UpdateSettingsAsync`, `GetVaultAsync`, `DeleteVaultAsync`, `GetDeletedVaultAsync`, `PurgeDeletedVaultAsync`, `ListVaultsByResourceGroupAsync`, `ListVaultsBySubscriptionAsync`, `ListDeletedVaultsAsync`, `CheckNameAvailabilityAsync` | Selected settings/SKU/tenant/network/retention; name check does not reserve. Updates do not expose all ARM fields or CAS. |
| `admin.Vaults` access policies | `ChangeAccessPoliciesAsync` | Add/replace/remove, at most 16 policies, eight secret permissions; explicit tenant/principal/application, no directory lookup. |
| [`admin.PrivateConnections`](../../../src/SecretKit.AzureKeyVault.Management/PrivateNetworking/PrivateConnectionAdministration.cs) | `GetPrivateConnectionAsync`, `ListPrivateConnectionsAsync`, `UpdatePrivateConnectionAsync`, `DeletePrivateConnectionAsync`, `ListPrivateLinkResourcesAsync` | Approve/reject existing connection; no private-endpoint provisioning. |
| [`admin.Roles`](../../../src/SecretKit.AzureKeyVault.Management/Access/RoleAdministration.cs) | `CreateRoleAssignmentAsync`, `GetRoleAssignmentAsync`, `DeleteRoleAssignmentAsync`, `ListRoleAssignmentsAsync`, `GetRoleDefinitionAsync`, `ListRoleDefinitionsAsync` | Vault-scoped writes, explicit same-subscription definition and principal; selected ancestor metadata is read-only. No custom-role writes or effective-permission proof. |
| [`admin.Notifications`](../../../src/SecretKit.AzureKeyVault.Management/Notifications/NotificationAdministration.cs) | `CreateOrUpdateNotificationAsync`, `UpdateNotificationAsync`, `DeleteNotificationAsync`, `GetNotificationAsync`, `ListNotificationsAsync`, `GetNotificationFullUrlAsync`, `GetNotificationDeliveryAttributesAsync` | Named vault-scoped Event Grid subscriptions; HTTPS webhook, three secret event kinds, at most ten static/dynamic delivery headers. No arbitrary destination catalog or delivery proof. |

### ARM and audit cloud selection

Notification webhooks require HTTPS on the default port and reject loopback,
unspecified, link-local, private and multicast IP literals, including IPv4-mapped
IPv6 addresses. URLs cannot contain user information or fragments. These checks
do not resolve DNS or certify remote delivery: operators must restrict trusted
destinations and enforce DNS, proxy and network egress policy.

Only public-cloud ARM administration is selected, through the SDK's
`ArmEnvironment.AzurePublicCloud` endpoint and audience. Each operation's
revision is generated from its exact method metadata in the locked SDK package;
SecretKit does not maintain an API-version override table.
This differs from runtime vault hostname acceptance. No arbitrary ARM resource
ID, endpoint, SDK model, JSON executor or directory administration is exposed.

The `AuditDiagnostics` constructor's `cloud` argument selects the SDK's
Public, USGovernment or China Logs audience descriptor. The SDK owns the
corresponding `LogsQueryClient.Endpoint`; SecretKit does not rewrite its host.
The default is `AuditCloud.Public`. The typed workspace or resource query owns
route construction. SecretKit freezes that initial request before credentials
and checks its exact URI and method again at dispatch.

These selections do not change ARM, infer a cloud from the vault, or fall back to another cloud.
The [ARM client configuration](../../../src/SecretKit.AzureKeyVault.Management/Internal/AdministrationContext.cs)
and [Logs client configuration](../../../src/SecretKit.AzureKeyVault.Management/Audit/AuditDiagnostics.cs)
are the source authority; [scope tests](../../../tests/SecretKit.AzureKeyVault.Management.Tests/Access/ScopeAuthorityTests.cs)
and [audit tests](../../../tests/SecretKit.AzureKeyVault.Management.Tests/Audit/AuditPartialResultTests.cs)
are controlled evidence, not sovereign or native qualification.
A named consumer's specific sovereign cloud requirement must bind endpoints,
audiences, API subsets, authorized identities and native effects before support
expansion. See [open gates](../../internal/INTEGRATION_QUALITY_FOLLOW_UPS.md).

### Explicit operation observation

Call `PrepareReceipt(scope, ManagementMutation.<operation>)` before each mutation.
Use that exact scope instance and client; Azure's management receipt is unrelated
to Infisical's same-named type. Dispatch evidence begins at the authenticated SDK
send boundary, not credential acquisition or unauthenticated challenge.
`ManagementOperation.CheckStatusAsync(cancellationToken)` performs an explicit
bounded SDK update; there is no background poller. Handles and receipts are
in-memory, not a restart journal. Status observations do not rewrite historical
start receipts or prove runtime delivery.

Own each successful `ManagementOperation` with `using` until its last status
check. Disposal closes admission immediately without polling or canceling the
remote operation. Already admitted checks finish under their existing deadlines
and cancellation tokens; the last check releases the handle's local resources.
New checks after disposal throw `ObjectDisposedException`. The supplied transport
remains host-owned.

Notification create/update uses `WaitUntil.Started`: even a start response saying
`Succeeded` begins pending until an explicit status check. Delete 200/204 is
terminal; 202 remains pending. Status URLs must match the selected origin,
resource path and revision. Notification DELETE also accepts a bounded subset of
originally issued regional Event Grid `operationResults` and `operationStatus`
URLs at the original operation's bound revision, in the selected subscription/resource group. Other status
URL forms remain unsupported. This exception does not broaden PUT/PATCH or
authorize arbitrary ARM requests; see
[controlled transport validation](../../../src/SecretKit.AzureKeyVault.Management/Internal/ControlledTransport.cs).
Update replaces the selected destination/event filter; advanced filters,
dead-letter/retry settings, managed identity and other destination kinds are not
exposed. Dispose `NotificationConfiguration`, `NotificationFullUrl` and each
returned delivery-attribute row; URLs/header fields are protected material.

Collections use `CollectionLimits(maximumPages: 4, maximumItems: 100,
timeout: null)` and expose `Items`, `Complete`, `Status`. Partial rows are not
complete success. If the SDK loses a native vault-list continuation, the adapter
returns incomplete `Unsupported` rather than inventing manual pagination.

Evidence: [ScopeAuthorityTests](../../../tests/SecretKit.AzureKeyVault.Management.Tests/Access/ScopeAuthorityTests.cs),
[RoleAdministrationTests](../../../tests/SecretKit.AzureKeyVault.Management.Tests/Access/RoleAdministrationTests.cs),
[NotificationAdministrationTests](../../../tests/SecretKit.AzureKeyVault.Management.Tests/Notifications/NotificationAdministrationTests.cs).
Remote provisioning, inherited access effects, private connectivity and actual
notification delivery remain unverified.

## Azure audit

Construct `AuditDiagnostics(monitoringCredential, transport,
maximumResponseBytes: 1024 * 1024, timeProvider: null)` separately. An
administrative credential does not prove Log Analytics query rights or that a
vault emits audit records.

`QueryAsync(new AuditQuery(vault, start, end, maximumRows: 100, timeout: null,
workspaceId: null), cancellationToken)` executes one canonical POST for a fixed
`AzureDiagnostics`/`AuditEvent` query restricted to that vault. Supply a workspace
GUID for workspace querying; omit it for resource querying. Windows are
start-inclusive/end-exclusive, at most one day; rows are 1..1,000; query timeout
defaults to 30 seconds and permits 1 second..2 minutes.

Results expose a narrow timestamp/finite operation/finite result projection.
Inspect `Complete` and `Error` as well as `Status`; a partial error can retain
useful rows with success status but incomplete coverage. Returned vault/category
are checked. No raw KQL, arbitrary columns, cross-resource query or inferred
cursor is exposed.

`QueryBatchAsync(queries, progress, timeout, cancellationToken)` is local
sequential execution, not deprecated native `/$batch`. Supply 1..16 queries,
matching single-use `AuditBatchProgress(count)`, and a total timeout of
1 second..2 minutes. Progress retains completed indexes on caller cancellation;
unfinished indexes remain null.
SDK logging/tracing/retries are disabled; host instrumentation remains separate.
Diagnostic-settings CRUD and categories are excluded, not callable features.
Missing logs do not establish absence of an operation. Even a matching audit
event does not establish current delivery to the intended identity.

Source: [AuditDiagnostics](../../../src/SecretKit.AzureKeyVault.Management/Audit/AuditDiagnostics.cs).
Evidence: [AuditPartialResultTests](../../../tests/SecretKit.AzureKeyVault.Management.Tests/Audit/AuditPartialResultTests.cs).
See [operations](../operations-and-compatibility.md) and
[current support](../provider-support.md) for the remaining native/platform gates.
