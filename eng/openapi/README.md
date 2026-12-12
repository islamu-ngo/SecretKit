# Reproducing the Infisical wire selections

From the SecretKit root on Linux, run the same check as the credential-free
CI job:

```sh
bash eng/verify-generated.sh
```

The check restores the pinned local NSwag tool and regenerates from the
checked-in selections, configs and templates in a temporary tree. It compares
two independent intermediate generations of each wire file byte-for-byte, exits nonzero
on drift, and never rewrites the checkout. Use an LF checkout, as CI does.
The installed tool or the repository's configured NuGet source must be
available; the check does not need a raw export or a provider connection.

Only re-derivation of the selections requires the external, byte-exact release
export. Do not put the raw file in the checkout. The following commands update
the selections in place; they are not the verification check.

```sh
dotnet run --file eng/openapi/DeriveWire.cs -- runtime /outside/raw-openapi.json
dotnet run --file eng/openapi/DeriveWire.cs -- management /outside/raw-openapi.json
```

Management selects 224 concrete operations, including the three existing SQL
rotation families. Six proxied-service operations have no upstream operation ID;
their local names are marked `x-secretkit-local-operation-id`. Their original
paths, schemas, statuses and deprecation metadata remain authoritative.
Identical nested Management schemas share private CLR declarations only when
their input/output and material policies agree. This keeps the selection below
the existing admission size bound without removing schema constraints.

Ordinary builds import `InfisicalWire.targets` in the two producer projects. On a missing or stale output the target restores the pinned local tool and generates under that project’s effective `IntermediateOutputPath` before compilation. Consumers of the installed packages need neither NSwag nor the selections.
For shared remediation checkouts, run each command with
`flock -o /tmp/secretkit-pre-release-remediation-build.lock env MSBUILDTERMINALLOGGER=off`.
Release admission binds the tool manifest, derivation and its
empty dependency lock, selection, configuration, templates and the generation target. Generated C# is intermediate build output.
The generated selection is compact JSON so the full contract stays within the
release tool's existing bounded-input limit; no schema constraints are removed.
When an authorized migration removes inventoried source or template inputs,
`admission-refresh-sources` accepts `--retire` followed by their exact relative
paths. Unlisted missing inputs still fail. Retirement cannot remove current
required inputs, existing files or foreign paths, and refresh changes only the
source array, preserving the operation policy.

## Management operation descriptors

The Management build also generates `ManagementDescriptors.g.cs` under the
project's effective `IntermediateOutputPath`. It uses the approved
[factory matrix](../../docs/internal/providers/infisical-management-descriptors.json),
the owned Management wire selection, and the
[reviewed grants](infisical-management-grants.tsv). The generator verifies the
approved matrix's byte digest, both directions of the mapping, the reviewed
grant-key coverage, and the exact success schema roots before writing any
descriptors. The 204 operations carry a synthetic empty-string schema marker
from wire derivation; it is checked as an empty marker, not read as a body.
Wire generation remains separate.
A reviewed change to the matrix requires explicit approval of its new digest.

Each named internal descriptor pairs the factory's response projection with
its selected wire evidence type. It keeps the host grant ID separate from
the wire ID, even when multiple factories select the same wire operation.
Generation validates configured reader types and argument shapes, including
the fixed acknowledgement window and SQL dialect subsets. The generated
descriptor does not create readers; the existing SDK factory and its helpers
own their construction and use.
The checked runtime path/query, independently built approval target, and
request-bound receipt remain distinct from that descriptor. There is no
runtime operation-ID lookup or registration.

Under the shared build lock, run `bash eng/openapi/verify-management-descriptors.sh`
for deterministic output and rejected-input cases. After building Management,
compare the compiled factory-to-grant mapping with the frozen independent
digest. This check takes only the built Management DLL (with sibling
dependencies), not the producer TSV, the matrix, or a historical DLL.

```sh
RestoreSources="$PWD/eng/openapi" NuGetAudit=false \
  dotnet run --file eng/openapi/VerifyManagementGrantBindings.cs -- \
  src/SecretKit.Infisical.Management/bin/Release/net10.0/SecretKit.Infisical.Management.dll
```

The original capture has 234 exact factory-key/grant pairs. Its 145
`reviewed-literal` rows came from the archived matrix (SHA-256
`648cefb57b258a15cc359e8ad28de0ae823b4d02e54d28d7d683a31405b4bfef`), and
89 `compiled-request` rows came from `ManagementRequest.OperationId` on
the archived pre-integration assembly (SHA-256
`8ac1da70ad1a5d38cc516726e425f185f79cd4e99db34e57aa97c9d4b06b4826`).
The capture did not read generator output. With that archive and its sibling
dependencies, replay under the shared lock:

```sh
mkdir -p artifacts/grant-replay
git show 2dfe524fb8c3ae150d8d329b2948e76885267e4a:docs/internal/providers/infisical-management-descriptors.json \
  > artifacts/grant-replay/original-matrix.json
RestoreSources="$PWD/eng/openapi" NuGetAudit=false \
  dotnet run --file eng/openapi/CaptureManagementGrantBindings.cs -- \
  artifacts/grant-replay/original-matrix.json \
  /baseline/SecretKit.Infisical.Management.dll
```

The capture only prepares and disposes synthetic public factory requests. It
does not execute them or contact a provider. The captured TSV SHA-256 is
`8c120efc6890b224149cafa793a72099cd78e7c54bbae6df29a36d2a64c93ec9`.

The approved options migration changed five signature keys in the matrix
(SHA-256 `11926e3060b3af155726bcc7002391c0675ffcfd98ddcf5fb0cd83207c88bdf8`)
and the reviewed TSV (SHA-256
`386afa6a970aa67981029ff85cb43bf54e84d28ce4875ced6fc47c8372084469`).
All grant and provenance cells are unchanged. The verifier requires the
exact `ProjectCreation`, `ProjectUpdate` and three `SqlRotationDeletion`
signatures, then restores their five historical keys for the digest.
Missing, duplicate or stale signatures fail verification.

The independent mapping digest is
`40d84bd6bc8e83a09007f575751f09f0ef070113066bcf4272275139cc22f803`.
It was frozen from the historical capture above, not from a generated
registry. Canonical encoding is UTF-8 without a BOM: exactly 234 distinct
keys in ordinal order, each encoded as `factoryKey<TAB>grantOperationId<LF>`.
There is no header or provenance column. The verifier reconstructs keys from
compiled public static factory signatures (qualified declaring type and
method, with comma-separated CLR parameter types) and reads grant IDs from
the compiled descriptors. To reproduce the digest from the historical capture,
save its output to `captured-grants.tsv` and run:

```sh
tail -n +2 captured-grants.tsv | cut -f1,2 | LC_ALL=C sort -t "$(printf '\t')" -k1,1 | sha256sum
```

For a negative control, exchange the `GetTokenAuth` and `GetUniversalAuth`
grant cells in an isolated copy of the producer TSV, regenerate and compile
Management there, and run the same verifier on that DLL. The build should
succeed, but the verifier must exit nonzero with an independent digest
mismatch. The factory keys, verbs and route templates must remain unchanged.

**Authority.** `DeriveWire.cs` verifies the raw SHA-256 before parsing. Runtime
selects 163 unique operation IDs: 73 fixed operations and 90 operations for the
closed 30-profile rotation surface. It retains the original method, path and
statuses, including multiple verbs at one path and the 201 and 304 responses.
Success and request schemas are lifted to local references for stable root
names. Other responses remain inline. The empty response descriptions and
document title are local OpenAPI scaffolding; annotations, examples and
unrelated vendor endpoints are not redistributed. Defaults remain server
annotations. The export does not
establish token lifetime policy, native authority, a winning import (D1) or a
folder watermark (D2).

**Customization.** Public NSwag 14.8.0 operation template models supply
method, path and parameters. Operation-local `x-secretkit-*` extensions
describe the independent CLR projection for the Liquid templates. A method
uses the Pascal-cased operation ID (the slash in `Unix/Linux` is collapsed).
Factory arguments are path values, then query values, then `HttpContent`
when declared. Query values are wire-formatted strings: required values cannot
be omitted; a null optional value leaves its parameter absent. The client
borrows the selected `HttpClient` and sends headers-first. Errors stay with
the existing bounded status-aware owner.
Each generated result implements `IWireResponse.SuccessStatus` from its
authoritative response code. The typed reader checks that value; validation-rule
creation therefore requires 201 without a separate handwritten status table.

`Client.Class.liquid` renders the operation-local DTO declarations instead of
using NSwag's default DTO pipeline. `Class.liquid` and `Enum.liquid` were
removed: implicitly inferred enums, UUID types and `object` unions cannot
preserve these Runtime projections. `WireUnion.liquid` owns typed alternatives;
`WireShape.liquid` owns branch matching and open-value handling. All are
generation inputs and belong in the release provenance binding.

Request and success DTOs have `Input` and `Result` suffixes; nested types use
the owning DTO and property name. Alternatives use one-based `Variant`
suffixes in schema order where a typed union is appropriate. Its converter scans a
copy of the bounded UTF-8 reader against branch shapes, then deserializes
only the first matching `anyOf` alternative. Branch metadata is generated
in `WireUnionContext`, with the caller's converter instances and
therefore the caller's material custody. No reflection serializer is used.
Management numeric values retain their original JSON tokens through the existing
`ManagementNumber` type and a private wire converter. Branch selection compares
decimal digits and decimal-text exponents exactly, without floating-point
rounding or exponent expansion. The public number's default JSON remains
redacted. Management acknowledgement messages remain available to domain
projections; Runtime's unused-message discard policy is unchanged.
Declared UUIDs are validated while their string representation is preserved;
unformatted identifiers remain opaque. Unused UUID text is checked without
creating a managed string. CLR projections do not serialize string enums as
numbers. The selected ECMA regex end anchors use strict end-of-input matching.
The operation owner still enforces business constraints, including
request-side constraints when constructing an alternative.

Inventory, dynamic metadata and secret mutation results use operation-local
evidence projections while their original schemas remain unchanged. Inventory
distinguishes missing, null, malformed and observed metadata; missing revision
evidence cannot become a qualified revision. Dynamic definitions and leases retain
decimal versions and enforce member/item and decoded UTF-16 limits even on skipped
content. SQL lease data uses direct protected-material conversion for its two
documented credential fields, never the open-value intermediate.

Single and bulk mutation envelopes distinguish approval from applied evidence.
Bulk parsing records the first row containing duplicate properties while rejecting
duplicates elsewhere, invalid Unicode and malformed enclosing JSON. Only after the
complete envelope is admitted can the operation preserve an earlier valid prefix;
the invalid row and unobserved items remain uncertain. Completed acknowledgements
can refine receipts before publication cancellation is rethrown. Cancellation
during body I/O still aborts. Custom converters may read ahead through a wrapped
value within the response cap; this is not a constant-memory guarantee.

Optional nullable input properties use `WireOptional<T>`: default means omitted,
`Null` means an explicit clear, and `From(value)` means supplied. Property-level
converters preserve this distinction under ordinary source-generated metadata,
including nested PATCH items and zero-valued numbers. Payload conversion uses
the caller's material converters; it does not introduce separate custody.

An authoritative unconstrained value is a `WireOpenValue` backed by a
`JsonElement`, checked for duplicate fields. Its size and depth are bounded by
the enclosing response reader, not by the DTO. It buffers raw JSON and does
not acquire `SecretMaterial` custody or promise zeroization. Keep it local to
the bounded parse; never retain or log it, or extract protected strings as
managed strings. For open responses that may contain credentials (such as
lease `data`), use an operation-owned streaming projection with material
custody rather than buffering the credential subtree in this intermediate.

Register consumed DTOs in the owning source-generated context for `JsonTypeInfo<T>`.
Per-parse custody disposes the selected material on any failure. Unused
protected strings are validated without materializing a managed string.
Authentication allows bounded additive root metadata by **SecretKit policy**,
not by changing the export; the bounded reader rejects duplicate names before
projection. See `THIRD-PARTY-NOTICES.md` for the build-only closure.

**Installed probe.** After the parent builds its candidate feed, publish
`tests/fixtures/SecretKit.InfisicalConsumer/SecretKit.InfisicalConsumer.csproj`
with `-c Release -r linux-x64 -p:LocalConsumerMode=runtime-aot`,
`-p:SecretKitCandidateVersion=<candidate>` and the parent’s isolated NuGet
configuration. Execute the published binary, not `dotnet run`. This mode has
only installed PackageReferences, uses a synthetic host-controlled handler,
and checks applied login, applied renewal and a named read with the renewed
bearer. Require exit 0 and no trim/AOT warnings. No provider is contacted.

The Management serialization probe is
`tests/fixtures/SecretKit.Infisical.Management.Aot.Tests/`.
It uses installed PackageReferences and the existing Management test assembly
identity, preserving the shipped friendship boundary, to
exercise private generated metadata under NativeAOT: three auth discriminators,
three SQL credential shapes, required project counts, opaque project identifiers,
exact numeric tokens and branch comparisons, acknowledgement metadata, root arrays, patch
presence/null/empty distinctions, and disposal after malformed or duplicate
tails. Publish for `linux-x64` with the exact `SecretKitCandidateVersion`,
isolated feed/cache/output and warnings as errors, then execute the native
binary. This proves serialization of those installed bytes; it does not replace
public Management operation parity or qualify a provider deployment.
