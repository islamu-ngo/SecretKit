# Infisical Management descriptor inventory

The [matrix](infisical-management-descriptors.json) records the approved
public factory signatures and dispatch bindings. Provider entitlements,
effect observations and native qualification require separate evidence.

The options migration replaced project creation and update parameter lists
with `ProjectCreation` and `ProjectUpdate`. The three SQL deletion factories
take `SqlRotationDeletion`. Omitted, false and true remain distinct for each
deletion choice. The matching approval helpers take the same options.
The [grant verifier](../../../eng/openapi/README.md) checks the five changed
signatures against their historical grants without changing the frozen digest.

## Reading the matrix

- `members` is the 235-member public inventory: 234 factories on 27 types and
  one executor. A `key` is the declaring type, method name, and ordered CLR
  parameter types; generic arity and return type are separate. The [public
  API baseline](../../../src/SecretKit.Infisical.Management/PublicAPI.Unshipped.txt)
  also retains source nullability and default arguments.
- `admissionId` links to `operations[].id` in the
  [Infisical admission policy](../releases/admission/infisical.json). A factory's
  `executorSelector` is the corresponding `factory.<admissionId>` variant of
  `i.management.ManagementClient.ExecuteAsync`. Neither field reproduces the
  policy's variant cases, prerequisites, or dispositions.
- `branches` lists reachable wire selections per signature. Each factory has
  one `default` branch on successful construction. A delegated `selection`
  and `binding` identify the source call and the selected helper. `wireId` is
  the owned OpenAPI `operationId`, not the grant's `ManagementRequest.OperationId`.
  `method` and `path` are the selected template; `grantOperation`,
  `checkedMethod`, `checkedPath`, and `target` are the corresponding C# binding
  expressions, not sample credentials, evaluated coordinates, or additional
  routes. Follow the named helpers from the row's source anchors.
- `repeatedQueryKeys` is the branch's exact transport allowlist, not a list of
  all query parameters. `[]` allows no repeated keys. The only nonempty lists
  are `ListOrganizationGroups` (`roles`), `ListGroupMembers`
  (`memberTypeFilter`), and `ReadAudit` (`eventClass`, `eventType`).
- `parameters` preserves the factory parameter declarations, including
  nullable and default inputs. `request.writer` identifies actual body
  construction, while `wireRootPresence` records top-level wire model
  constraints only; it is not an assertion that the public writer exposes
  every schema field or state. Inspect the writer and its inputs for nested
  choices and null/omit rules. `response` gives the selected success status,
  wire model, concrete reader type and typed success projection. It is not a
  copy of the complete request or response schema.
- `response.configuredReader` is `null` when the factory supplies no converter,
  or an object with `type` and ordered `arguments` (C# expressions as strings).
  It is separate from the evidence `readerType` and success `projection`.
  The 18 configured bindings comprise 11 `(offset, limit)` readers, one
  `(0, 100)` reader on `UpdateProjectMembershipRoles`, and six SQL subset
  readers passed through the family helper with `CredentialType` bound by the
  selected family.
- `wire` covers all 224 IDs in the [owned management wire
  selection](../../../eng/openapi/infisical-wire-management.openapi.json).
  Every `uses` entry reverses exactly one `(key, selector, wireId)` binding.
  There are no unused IDs in this baseline. The 122-row historical coverage
  inventory includes a `MissingContract` row; it is supplemental research,
  not either denominator here.

## Dispatch and authority policy

`management-execute-once` is a route-independent executor, not a 225th route.
[ManagementClient.ExecuteAsync and ExecuteOnceAsync](../../../src/SecretKit.Infisical.Management/Execution/ManagementClient.cs)
admit the selected authority and an exact grant before token acquisition.
`ManagementTransport.BuildAsync` checks the generated method, origin, path and
query against the hand-authored intent before attaching the selected bearer.
The [grant and receipt types](../../../src/SecretKit.Infisical.Management/Authorization/ManagementAuthorization.cs)
bind grants to the issuer, client, operation and exact target, and receipts to
one client and one immutable request. The scope is organization plus exact
project selector; null is absent, not a wildcard, and differs from empty.

`read` forbids a receipt. `mutation` requires a fresh exact-request receipt,
spent immediately before send. There is no executor replay. The executor
preserves callback failures, applies the request and response budgets, and
projects the selected exact success code through
[ManagementRequest](../../../src/SecretKit.Infisical.Management/Execution/ManagementContracts.cs).
It records `Applied` after projection, `Pending` for HTTP 202, `Conflict` for
classified conflict and `Rejected` for the admitted rejection cases. Unknown
response evidence does not establish rollback. Cancellation propagates and
does not undo effects; a late unpublished disposable result is disposed.
An error response is classified separately from its optional bounded detail.

## Route reuse and exceptions

| Selection | Source distinction to carry into redesign |
|---|---|
| `createIdentityAuthTemplate`, `updateIdentityAuthTemplate` | [Template variants](../../../src/SecretKit.Infisical.Management/Identities/IdentityTemplateVariants.cs) select fields by the typed configuration variant. Rename-only update delegates with absent configuration; configuration update requires fields. The create, LDAP and Kubernetes entry points are separate public rows. |
| `deleteIdentityAuthTemplateUsage` | [Template variants](../../../src/SecretKit.Infisical.Management/Identities/IdentityTemplateVariants.cs): the singular factory wraps one identity ID; the plural factory accepts the list. |
| `createProjectIdentityMembership`, `createProjectGroupMembership` | [Membership factories](../../../src/SecretKit.Infisical.Management/Access/Memberships.cs): convenience factories wrap the role list; the role-selection factories retain explicit presence choices. The four `ChangeProjectIdentity` callers check the same `ProjectIdentityPath(projectId, identityId)`, but the grant operation ID uses `post` for both additions, `patch` for role update, and `delete` for removal. POST/PATCH bind `RoleSelectionTarget` and the selected roles' `WriteObject`; DELETE binds only the organization, project and identity IDs and has no writer. |
| `listSecretRotations`, `listSecretRotationOptions` | [SQL family helper](../../../src/SecretKit.Infisical.Management/Rotations/SqlSecretRotationFamily.cs): each route is reused by three fixed dialect views. The secondary selector and reader bind the dialect; the subset list is not complete. Credential-check factories select one branch of the private dialect switch and read no body on 204; they still require mutation receipts. Nullable SQL deletion flags remain omitted when absent and encode both true and false when supplied. |

[Audit settings](../../../src/SecretKit.Infisical.Management/Audit/GovernanceOperations.cs)
selects GET versus PUT and organization versus project from the helper
arguments; each of its four public entry points fixes one route. Group
membership add/remove helpers similarly receive fixed branch arguments.
The executor does **not** derive receipt policy from the HTTP verb:
`SearchIdentities`, `CountIdentities`, and
`InspectProjectMembershipByUsername` use POST with `mutation: false`; their
resolved bindings are in the matrix.

The checked path and grant-operation review also resolved bare bindings in
group identity/user changes, audit settings and audit reads, legacy privilege
changes, project listing, and gateway, proxied-service and SQL rotation
creation. The checked paths retain runtime escaping and query construction
where used; the wire templates are not substituted for those expressions.

## Review

Review additions or removals against both the compiled member surface and the
owned wire selection. Check each changed binding against the constructor and
dispatcher before updating its forward and reverse rows. Admission remains
the only support-policy owner. This inventory does not authorize a new
operation, certify completeness of a provider deployment, or start TASK-3.5.
