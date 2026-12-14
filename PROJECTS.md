# SecretKit project guide

Use this map to locate a change's owner before editing. Package presence does not establish complete API or provider support; check the [current preview](docs/public/current-preview.md) first.

## Five-minute mental model

Core defines common reads, inventory, references, outcomes, and disposable material. Provider packages depend inward on Core and preserve native semantics. Management packages separate administrative dependencies from ordinary runtime access. Configuration export and hosting are independent optional composition layers.

The immediate 2026-10-23 priority is
[Infisical-first local-package readiness](docs/internal/INFISICAL_LOCAL_READINESS.md).
The five-package local profile is separate from the existing
nine-package public release family and the [Free prerelease policy](docs/internal/adr/ADR-010-infisical-free-preview.md).
Azure and management completion are not
prerequisites for that local goal; their existing regression protection remains.
No Event or Configurator repository implementation belongs in this workstream.

The 49 runtime, sample, tool and test projects target `net10.0`. The two Roslyn components target `netstandard2.0`. Only the nine SDKs are packable. The frozen Infisical registry is `ContractResearchOnly` evidence, not current admission. The basic management inventory has 122 research rows / 121 callable projections in five families, no connector families, and does not enumerate all retained administration.

The [accepted scope decision](docs/public/connector-scope-decision.md) removes the broad third-party connection/sync catalog, retaining project/identity/access administration, native SQL rotation configuration and runtime features, and existing gateway/proxy administration. Ordinary provider reads need no external connector. Local post-removal verification passed; live-provider gates remain separate.

The application supplies identities and owns validation, activation, persistence, and readiness. SecretKit does not grant permissions, choose fallback principals, or orchestrate deployments. See [architecture](docs/internal/SDK_ARCHITECTURE.md) and [runtime contracts](docs/internal/RUNTIME_CONTRACTS.md).

[ADR-007](docs/internal/adr/ADR-007-nswag-decoupled-hosting-and-gate-preserving-release.md)
records the nine-package topology and distinguishes local source and installed
verification from live provider, hosted platform, and publication qualification.

## Package and test owners

| Owner | Source | Main Test Suite |
| --- | --- | --- |
| Common contracts and material | [SecretKit.Core](src/SecretKit.Core/) | [Core tests](tests/SecretKit.Core.Tests/) |
| Infisical runtime and native lifecycle | [SecretKit.Infisical](src/SecretKit.Infisical/) | [Infisical tests](tests/SecretKit.Infisical.Tests/) |
| Azure secret data plane | [SecretKit.AzureKeyVault](src/SecretKit.AzureKeyVault/) | [Azure tests](tests/SecretKit.AzureKeyVault.Tests/) |
| Infisical administration | [SecretKit.Infisical.Management](src/SecretKit.Infisical.Management/) | [Infisical management tests](tests/SecretKit.Infisical.Management.Tests/) |
| Azure administration and audit | [SecretKit.AzureKeyVault.Management](src/SecretKit.AzureKeyVault.Management/) | [Azure management tests](tests/SecretKit.AzureKeyVault.Management.Tests/) |
| Prepared generations and export | [SecretKit.Extensions.Configuration](src/SecretKit.Extensions.Configuration/) | [Configuration tests](tests/SecretKit.Configuration.Tests/) |
| Provider-neutral HTTP pipelines and read retry | [SecretKit.Extensions.Hosting](src/SecretKit.Extensions.Hosting/) | [Hosting tests](tests/SecretKit.Hosting.Tests/) |
| Explicit hosted maintenance | [SecretKit.Extensions.Hosting.Infisical](src/SecretKit.Extensions.Hosting.Infisical/) | [Hosting tests](tests/SecretKit.Hosting.Tests/) |
| Azure runtime DI and local health | [SecretKit.Extensions.Hosting.AzureKeyVault](src/SecretKit.Extensions.Hosting.AzureKeyVault/) | [Hosting tests](tests/SecretKit.Hosting.Tests/), [installed probe](tests/fixtures/SecretKit.AzureHostingConsumer/) |

Cross-cutting verification lives in [tests](tests/), including architecture, consumer, assessment, package, and release suites. The [internal hub](docs/internal/README.md) routes provider registries and compatibility evidence.

Within each package, capability folders organize implementation while public
namespaces remain package-root namespaces. Core separates primitives, material,
reading, outcomes and receipts; Configuration separates snapshots, generations
and export; Infisical Hosting separates registration, lifecycle and diagnostics.
Infisical groups authentication, secrets, dynamic profiles, rotation, imports,
organization and transport. Management separates access, identities, projects,
SQL rotations, gateways, audit and transport. Azure separates secret operations
and native lifecycle from its optional access, vault, notification and audit
administration. Public namespaces follow API ownership, not folder depth.

Build defaults live in root `Directory.Build.props`; `src/Directory.Build.props`
adds XML documentation and package validation, and `tests/Directory.Build.props`
keeps test infrastructure nonpackable without forcing executable output.
Root `Directory.Build.targets` owns late package README/notices items. Keep the
standard project-local `bin/` and `obj/` outputs and put package archives under
root `artifacts/`, in a fresh directory for each qualification candidate.

The Core-only `SecretKit.Testing` fixture and provider-specific
`SecretKit.Testing.Infisical` fixture are nonpackable. `SecretKit.TestHarness`
shares host-side candidate/launcher helpers and depends on the Release tool.
Isolated installed consumers retain explicit protocol/scenario source links and
package references; they never reference the host harness or product projects.

The [shared provider suite](tests/SecretKit.ProviderContract.Tests/) exercises
common invariants through actual Infisical and Azure adapters. It does not replace
native effect tests. Follow [provider onboarding](docs/internal/PROVIDER_ONBOARDING.md)
and [current support](docs/public/provider-support.md) before extending a provider.

## Samples and tools

After the Release build use `dotnet run --no-build -c Release --project samples/QuickStart`.
Substitute [ConfigurationReload](samples/ConfigurationReload/), RuntimeConfiguration,
ProviderAssessment or Infisical.OperatorWorkflow to exercise the other offline examples.
[QuickStart](samples/QuickStart/) uses an in-memory reader.

[AspNetCore](samples/AspNetCore/) and [Worker](samples/Worker/) require an authorized
Infisical instance. Supply `SECRETKIT_ORIGIN`, `SECRETKIT_CLIENT_ID`,
`SECRETKIT_PROJECT_ID`, `SECRETKIT_ENVIRONMENT` and `SECRETKIT_CLIENT_SECRET`
through the host. Both samples require `SECRETKIT_KEY`. Never check these inputs in.

- [LiveProvisioner](tools/SecretKit.LiveProvisioner/): nonpackable host for
  private clone-root configuration, SDK-backed fixture provisioning and explicit
  live runners. Start with the [provisioning guide](docs/internal/LIVE_INFISICAL_PROVISIONING.md),
  [environment template](.env.example) and [local Podman lifecycle](eng/live-infisical/).
  Offline checks, local Community Edition observations, remote deployment
  evidence and release qualification remain separate.

- [Infisical.ConsoleDemo](tests/PackageQualification/Infisical.ConsoleDemo/): package-only console
  read/explicit-write consumer; pack/select a candidate before restoring it.
  It is deliberately outside the pre-pack solution build. Its process tests
  require explicit demo candidate directory/version inputs; offline outcomes
  do not establish live conformance.

- [Infisical.WorkerDemo](tests/PackageQualification/Infisical.WorkerDemo/): independent package-only
  Generic Host worker with awaited required admission, explicitly selected
  session, opt-in scheduled maintenance and bounded work/renew/stop controls.
  App-only Hosting 10.0.12 does not change SDK profile graphs. Actual installed
  host/renewal/drain tests live in `SecretKit.Demo.Tests/WorkerDemoTests.cs`;
  injected-time lifecycle tests remain in `SecretKit.Hosting.Tests`.

- [Infisical.WebDemo](tests/PackageQualification/Infisical.WebDemo/): loopback-only installed-package
  Kestrel API with awaited required admission, separate liveness/readiness,
  explicit stdin activation controls and request-pinned downstream job clients.
  ASP.NET is confined to this nonpackable app. Actual HTTP handover, denial,
  optional-failure and disclosure tests live in `SecretKit.Demo.Tests/WebDemoTests.cs`;
  these controlled process observations are not native qualification.

- [RuntimeConfiguration](samples/RuntimeConfiguration/): offline required bootstrap and generation ownership.
- [Infisical.OperatorWorkflow](samples/Infisical.OperatorWorkflow/): nonpackable
  offline Universal Auth, value-free review, receipt-preserving bulk apply,
  intended-identity reads and explicit sign-out. Consumer tests reference the
  executable project and exercise its real entrypoint with deterministic wire
  failures; no native or installed-package qualification is implied.
- [Controlled measurements](tests/Benchmarks/SecretKit.Benchmarks/Measurements.cs): nonpackable fixed local workload, also linked into the isolated exact-package consumer generated by `SecretKit.Demo.Tests/DemoQualityTests.cs`; [records and recovery guide](docs/public/demos-and-recovery.md).
- [ProviderAssessment](samples/ProviderAssessment/): offline administrator visibility versus intended-identity delivery.
- [ConsumerBaseline](tools/SecretKit.ConsumerBaseline/): run with no arguments for the offline comparison. Only the exact `live-infisical` command selects the separately authorized live path. Extra or unknown arguments fail before setup.
- [Release](tools/SecretKit.Release/): release verification and publication tooling with separate authority gates.
- [Benchmarks](tests/Benchmarks/SecretKit.Benchmarks/): nonpackable offline measurement runner;
  run `dotnet run --project tests/Benchmarks/SecretKit.Benchmarks -c Release` from
  the repository root. Installed-package measurements use the separate qualified
  consumer described above; local timings are not provider performance claims.
- [BenchmarkDotNet measurements](tests/Benchmarks/SecretKit.Sdk.Benchmarks/README.md)
  cover read, inventory, snapshot and mutation throughput and allocation at
  1 KiB, 100 KiB and 1 MiB, with a separate pinned object heap probe.

Do not treat a tool or sample as a remote execution grant. Publication and live-provider checks require their actual authorization.

## Commands

The [diagnostic project](eng/analyzers/SecretKit.CodeStyle.Analyzers/) runs
in the compiler for libraries and repository test hosts. The separate
[fix provider](eng/analyzers/SecretKit.CodeStyle.CodeFixes/) uses Roslyn
Workspaces. SK0001 through SK0004 address argument readability. SK0005 flags
ambiguous positional records. Review every SK0006 suspected argument swap
manually against the intended authority and operation. It has no automatic fix.
The [offline tests](tests/SecretKit.CodeStyle.Analyzers.Tests/) exercise
binding, fixes, method length and reviewed type size exceptions.
The two native conformance `Admission` directories and two linked Infisical
consumer drivers preserve their independently reviewed evidence formats.
SK0001 through SK0005 are advisory there. SK0006 stays an error. The
[exception inventory](tests/SecretKit.Architecture.Tests/SecuritySuppressionTests.cs)
rejects changes to these scopes without review.

Run `bash eng/check-docs.sh` for relative paths and anchors. On Linux x64,
`bash eng/scan-secrets.sh` checks the current source selection with a
digest-pinned scanner. It downloads the tool on first use and omits ignored
local files. This scan does not cover repository history or installed archives.

Run from the SecretKit root with the SDK in [global.json](global.json). The complete SDK handoff commands are in [AGENTS.md](AGENTS.md); the onboarding sequence is in [CONTRIBUTING.md](CONTRIBUTING.md).

Run `bash eng/check-projects.sh` **before restoring either solution**. The isolated
file app compares both lists, declared imports and project paths against
[projects.tsv](eng/projects.tsv). Each row records membership (M main, C conformance,
MC both, - standalone), role, checkout path and direct project references.
Review changes to the inventory independently of solution edits. Run
`bash eng/check-projects.sh --self-test` to exercise drift controls. The 41 and 10
solution members share eight projects. The three demos, four installed probes and
statistical benchmark stay outside both solutions. The architecture suite separately
evaluates all 51 projects and checks emitted SDK dependencies. These checks assume
trusted build logic. They cannot isolate arbitrary MSBuild execution.

For a focused inner loop after locked restore:

```bash
dotnet build tests/SecretKit.Core.Tests/SecretKit.Core.Tests.csproj --configuration Release --no-restore
dotnet test --project tests/SecretKit.Core.Tests/SecretKit.Core.Tests.csproj --configuration Release --no-build
```

Replace the project with the affected suite. Tests use TUnit and Microsoft.Testing.Platform, not the VSTest runner. Focused checks do not replace the repository's required SDK exit checks.

After the bootstrap restore/build, the Release tool owns fixed verification lanes:

```bash
dotnet tools/SecretKit.Release/bin/Release/net10.0/SecretKit.Release.dll verification ordinary
dotnet tools/SecretKit.Release/bin/Release/net10.0/SecretKit.Release.dll verification ordinary --coverage
dotnet tools/SecretKit.Release/bin/Release/net10.0/SecretKit.Release.dll verification prepare-local "$PWD/artifacts/local-cohort-unique"
dotnet tools/SecretKit.Release/bin/Release/net10.0/SecretKit.Release.dll verification post-pack "$PWD/artifacts/local-cohort-unique"
```

Every main-solution test host has an explicit owner. Ordinary includes all
source-only hosts; Package, Demo, and the Release archive/installed-observation
classes run in post-pack with verified cohort-derived selectors. Other Release
classes are discovered from compiled test metadata. Coverage is independently
compared with solution project metadata.
CI uses the `--coverage` variant of the ordinary lane. It requires at least
80% line and 70% branch coverage separately for Core, Infisical, Azure Key Vault
and both management assemblies in their own test hosts, plus Configuration
and all three Hosting assemblies. Hosting produces one report with three
independently checked results. Only generated
`obj/**/*.g.cs` files are filtered. Linked source remains in scope.
Each run writes seven Cobertura reports under `artifacts/verification/coverage/`
in the offline verification artifact. A missing or ambiguous report fails the run.

[Core mutation tests](.github/workflows/mutation.yml) run in a separate checkout.
Start at the repository root and run Stryker from the Core test project so
it discovers a single test host even when the root contains multiple solutions.
Avoid concurrent builds in that checkout.

```bash
dotnet restore tests/SecretKit.Core.Tests/SecretKit.Core.Tests.csproj --locked-mode
(cd tests/SecretKit.Core.Tests && dotnet dnx dotnet-stryker@5.2.0 --configfile ../../NuGet.Config -- --config-file ../../stryker-config.json --output ../../artifacts/stryker --skip-version-check)
```

Stryker uses the MTP host and fails below 70%. Keep the JSON reports in
`artifacts/stryker/` local because they include source.

On Linux x64, after `verification prepare-local`, run
`bash eng/verify-aot.sh "$PWD/artifacts/local-cohort-unique"` with the same
cohort directory. This checks restored archive hashes, publishes and runs
the trimmed native consumers for Core, Infisical runtime and management,
Configuration, Hosting and Hosting.Infisical. Azure remains outside this check.

Missing executables, failed children and zero discovery fail the lane, while
independent hosts still run. Preparation rejects existing output directories and
retains original archives, symbols, independent rebuilds and staged demo locks.
See [local packages](docs/public/local-packages.md) for immutable producer and
host-local observation ownership.

`SecretKit.Conformance.slnx` builds the two source-built conformance hosts and
their source/tool/host-fixture dependencies. Restore it with `--locked-mode`,
then build with `-c Release --no-restore`. Select documented offline filters
explicitly; live child stages remain controlled by their authorized parent
scenarios. Candidate-dependent demos and installed-package consumers are a
separate post-pack stage described in [local packages](docs/public/local-packages.md).
After that build, `verification offline-conformance` needs Linux with bubblewrap
and working user and network namespaces. The [approved selectors](tools/SecretKit.Release/Verification/Offline/)
cover synthetic cases only. An unavailable sandbox, unmatched filter or changed
test identity invalidates the run. Never substitute a full conformance host.

On Linux x64 run `bash eng/verify-aot.sh "$PWD/artifacts/local-cohort-unique"`
against the same checked cohort. It runs the consumer plus separate friend and
public-only management probes. Run `bash eng/verify-generated.sh` to check clean
independent wire, descriptor and ARM generation before packaging.

Documentation changes use relative-link, formatting, and path/command validation. No product build is needed when product behavior is unchanged.
