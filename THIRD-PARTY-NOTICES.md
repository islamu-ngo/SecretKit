# Dependency provenance

SecretKit is independently authored under the repository MIT license. No vendor,
Event or Configurator implementation source or expressive schema is incorporated.
Public protocol identifiers are retained only where interoperability requires them.

Direct packages are distributed through nuget.org; the candidate package metadata
checked on 2026-10-09 declares MIT for TUnit 1.73.19, Azure.Security.KeyVault.Secrets
4.11.2, Azure.Core 1.63.0 and Microsoft.Extensions packages 10.0.12.
Their copyrights and licenses remain with their respective contributors.

Core has no external runtime dependency. Azure packages are optional provider dependencies;
Microsoft.Extensions packages are optional composition dependencies. TUnit is
test-only and is not distributed as a runtime dependency.

Restore-generated lockfiles identify exact direct/transitive versions and
content hashes. Resolved dependency notices and vulnerability evidence are a
required gate before distribution, not proved by this direct-metadata record.
No copied third-party source is included in these packages.

## Current nine-package dependency graph (2026-11-29)

The nine library locks resolve 59 external package/version pairs, excluding the
three private build tools. The table below records that union; an individual
consumer resolves only its selected package graph. Before the Polly.Core update
recorded below, both solution locked restores
passed with NuGetAudit enabled for all dependencies at low severity. All 59
cached archives passed native NuGet signature verification, and its content
hashes matched the locks and restored metadata. Separately, archive SHA-512
matched each archive sidecar; signed archive bytes and NuGet content hashes
are distinct identities. All restored sources were nuget.org.

| Component | Resolved versions | License |
| --- | --- | --- |
| Azure.Core | 1.63.0 | MIT |
| Azure.Monitor.Query.Logs | 1.0.0 | MIT |
| Azure.ResourceManager | 1.14.0 | MIT |
| Azure.ResourceManager.Authorization | 1.1.7 | MIT |
| Azure.ResourceManager.EventGrid | 1.1.0 | MIT |
| Azure.ResourceManager.KeyVault | 1.4.0 | MIT |
| Azure.Security.KeyVault.Secrets | 4.11.2 | MIT |
| Microsoft.Bcl.AsyncInterfaces | 10.0.10 | MIT |
| Microsoft.Extensions.AmbientMetadata.Application | 10.11.1 | MIT |
| Microsoft.Extensions.Compliance.Abstractions | 10.11.1 | MIT |
| Microsoft.Extensions.Configuration | 10.0.13 | MIT |
| Microsoft.Extensions.Configuration.Abstractions | 10.0.10, 10.0.13, 10.0.12 | MIT |
| Microsoft.Extensions.Configuration.Binder | 10.0.13 | MIT |
| Microsoft.Extensions.DependencyInjection | 10.0.13 | MIT |
| Microsoft.Extensions.DependencyInjection.Abstractions | 10.0.10, 10.0.13 | MIT |
| Microsoft.Extensions.DependencyInjection.AutoActivation | 10.11.1 | MIT |
| Microsoft.Extensions.Diagnostics | 10.0.13 | MIT |
| Microsoft.Extensions.Diagnostics.Abstractions | 10.0.10, 10.0.13, 10.0.12 | MIT |
| Microsoft.Extensions.Diagnostics.ExceptionSummarization | 10.11.1 | MIT |
| Microsoft.Extensions.Diagnostics.HealthChecks | 10.0.12 | MIT |
| Microsoft.Extensions.Diagnostics.HealthChecks.Abstractions | 10.0.12 | MIT |
| Microsoft.Extensions.FileProviders.Abstractions | 10.0.10, 10.0.13, 10.0.12 | MIT |
| Microsoft.Extensions.Hosting.Abstractions | 10.0.10, 10.0.13, 10.0.12 | MIT |
| Microsoft.Extensions.Http | 10.0.13 | MIT |
| Microsoft.Extensions.Http.Diagnostics | 10.11.1 | MIT |
| Microsoft.Extensions.Http.Resilience | 10.11.1 | MIT |
| Microsoft.Extensions.Logging | 10.0.13 | MIT |
| Microsoft.Extensions.Logging.Abstractions | 10.0.10, 10.0.13, 10.0.12 | MIT |
| Microsoft.Extensions.Logging.Configuration | 10.0.13 | MIT |
| Microsoft.Extensions.ObjectPool | 10.0.13 | MIT |
| Microsoft.Extensions.Options | 10.0.10, 10.0.13 | MIT |
| Microsoft.Extensions.Options.ConfigurationExtensions | 10.0.13 | MIT |
| Microsoft.Extensions.Primitives | 10.0.10, 10.0.13 | MIT |
| Microsoft.Extensions.Resilience | 10.11.1 | MIT |
| Microsoft.Extensions.Telemetry | 10.11.1 | MIT |
| Microsoft.Extensions.Telemetry.Abstractions | 10.11.1 | MIT |
| Microsoft.Identity.Client | 4.90.0 | MIT |
| Microsoft.Identity.Client.Extensions.Msal | 4.90.0 | MIT |
| Microsoft.IdentityModel.Abstractions | 8.14.0 | MIT |
| Polly.Core | 8.6.6 | BSD-3-Clause |
| Polly.Extensions | 8.4.2 | BSD-3-Clause |
| Polly.RateLimiting | 8.4.2 | BSD-3-Clause |
| System.ClientModel | 1.16.0 | MIT |
| System.Memory.Data | 10.0.10 | MIT |
| System.Security.Cryptography.ProtectedData | 4.5.0 | MIT (bundled LICENSE.TXT) |
| System.Threading.RateLimiting | 8.0.0 | MIT |

These dependencies remain separately delivered NuGet packages; SecretKit does
not embed their assemblies or change their terms. Preserve original dependency
archives and legal payloads when distributing a feed. Assembly bundlers must
carry the complete upstream license and notice files, not just this table.
System.Security.Cryptography.ProtectedData 4.5.0 has a legacy license URL; its
bundled LICENSE.TXT confirms MIT, copyright .NET Foundation and Contributors.
Its separate THIRD-PARTY-NOTICES.TXT has SHA-256
`7864a01e2fdef7e8fdf81b906efb1466f083206affea7ba7e6dadea429754765`.
The Runtime and ASP.NET umbrella payloads identified below also remain required
when their assemblies are repackaged. These package checks establish provenance
and dependency admission, not provider authority or publication approval.

Infisical Runtime and Management operations use build-time NSwag generation
from selected functional facts of the pinned Infisical export, with independently
authored templates and domain validation. No production, test or assessment
project depends on the official Infisical .NET SDK.

### Infisical contract generator (build only)

The repository-local `NSwag.ConsoleCore` 14.8.0 tool is restored from nuget.org,
not referenced by any shipping project. Both the downloaded and restored `.nupkg`
matched the NuGet catalog SHA-512:
`m6fAfBMc7luyJreO/DHjEdL2irQGIBXb166ZQ2uJxV4nxlQ+l3B6ezCppWt+8B05xgi2ZW9/TAb1uXTzjdjnNQ==`.
The Net100 tool runs on the .NET and ASP.NET Core 10 shared frameworks. Its
`dotnet-nswag.deps.json` identifies this build-host closure:

| Family | Included components | Version | License |
|---|---|---|---|
| NSwag | dotnet-nswag, AspNetCore.Launcher, CodeGeneration, CodeGeneration.CSharp, CodeGeneration.TypeScript, Commands, Core, Core.Yaml, Generation, Generation.AspNetCore | 14.8.0 | MIT |
| NJsonSchema | NJsonSchema, Annotations, CodeGeneration, CodeGeneration.CSharp, CodeGeneration.TypeScript, NewtonsoftJson, Yaml | 11.6.2 | MIT |
| Other | Fluid.Core; Namotion.Reflection; Newtonsoft.Json; TimeZoneConverter; YamlDotNet | 2.30.0; 3.5.1; 13.0.3; 7.0.0; 16.3.0 respectively | MIT |
| Parser | Parlot | 1.4.0 | BSD-3-Clause |

NSwag identifies revision `9fa77c87ad2653e8f29903b1c0bdecc96d3df165`;
NJsonSchema identifies `a2e3af5f9c9a6bf9a03719b23a6c820d6dcc229f`.
Tool binaries, their templates and the raw vendor export are not shipped.
If redistributing tool artifacts separately, retain their original copyright,
license and notice files. Tool licenses are not a grant to redistribute the export.

Optional Azure administration uses Azure.ResourceManager.KeyVault 1.4.0 and
Azure.Monitor.Query.Logs 1.0.0. Their NuGet nuspec metadata was inspected on
2026-10-09 and 2026-11-22 respectively:
both declare MIT and the Azure SDK repository. Recorded source commits are
75a7ef8ab6eae983be2334991e4584a4f5f91d71 and
a29f72b8ecce0f2058f189b35cd00c833d513ef1 respectively. The Logs package
requires Azure.Core 1.49.0 or later for both target frameworks. These dependencies belong
only to the management package, not Core, common reads or application bootstrap.
Their transitive graph and distribution evidence remain part of the release gate.

Remaining admitted Azure RBAC and notification families select optional
Azure.ResourceManager.Authorization 1.1.7 and Azure.ResourceManager.EventGrid
1.1.0. Their official NuGet nuspecs declare MIT and Azure SDK source commits
f1ce8e8a389e35c76d1c108ec29b06e58ad7960c and
707f264e1c541be0f5af8d9215f00ed5eabb5173, inspected on 2026-10-09. They remain
management-only dependencies; selection does not establish callable family
coverage, permission or live conformance.

## Build-only trimming, SPDX SBOM generation and public API analysis

Reviewed on 2026-11-16: the pinned .NET SDK (`10.0.404`) selects
Microsoft.NET.ILLink.Tasks **10.0.15** for library trimming analysis. Its
restored NuGet nuspec declares **MIT**, Microsoft Corporation copyright, and
`dotnet/dotnet` revision `8e0f8ed2312954727f8919d7d1c2f78b483b4ee7`.

Release packaging also selects Microsoft.Sbom.Targets **4.1.13** with
`PrivateAssets="All"` (`developmentDependency: true`) to embed SPDX 2.2 SBOM
manifests (`_manifest/spdx_2.2/manifest.spdx.json` and `.sha256`) in packed
`.nupkg` archives. Its restored NuGet nuspec declares **MIT**, Microsoft
Corporation copyright, and `microsoft/sbom-tool` revision
`4d2b44739b4317ff2655b4076292ca2522d376bf`.

Reviewed on 2026-11-29: Microsoft.CodeAnalysis.PublicApiAnalyzers **5.6.0**
is selected with `PrivateAssets="All"` in all nine library projects. Its NuGet
nuspec declares **MIT**, Microsoft Corporation copyright,
`developmentDependency=true`, no package dependencies, and `dotnet/roslyn` revision
`c0573ed0a7dc3e3b4d2e70da47f97cc51a35524f`. `dotnet nuget verify --all`
verified the Microsoft author and nuget.org repository signatures.

| Analyzer artifact | SHA-256 |
| --- | --- |
| NuGet archive | `d3ea70f5682d7538e628e8bfff90632649e7702d9e4ebf365c643ed82ee1e510` |
| Nuspec embedded in archive | `f8ae6716f7c7796df3bb71ff9175c7ad6511e8cfc5029e0f070596ea1e6a3ba0` |
| NuGet flat-container nuspec (same metadata) | `e91630c3d096645f46d67143676417a31de819cf38116312e675f5d93a67f58a` |
| Embedded `ThirdPartyNotices.txt` | `0eabe2880daf9bfb25ac160b1e779c5da95a88406dd06cdb570ec7edb5eabb76` |

The archive declares MIT through the nuspec license expression, not a separate
license file. Retain the original archive, bundled third-party notices, and
Microsoft attribution and MIT terms below if redistributing the analyzer.
The nine analyzer lock entries match the restored NuGet content hash:
`W4kJGezNIKLzo0Ak5FAQDFvkMf2U7DtGL4THmHyRSApfKsKt5V+eX/bU0ZLKAt/uf9Bb2o1bi0YDKj/GRB/vYQ==`.

The nine library locks record these private build-only dependencies, which
are not dependencies of shipped SecretKit packages or their runtime closures.
Release packaging also filters these tools from the SBOM component-detection
input (`project.assets.json`) so embedded `_manifest/spdx_2.2/manifest.spdx.json` records only
shipped dependencies matching the `.nuspec` graph and pass fail-closed archive
and candidate SHA-256, `packages[]`, `files[]`, and `relationships[]` checks.
Retain original archives and MIT legal notices if redistributing build tools.
Enabling build-time analyzers does not by itself declare trimming or NativeAOT
compatibility where an optional provider dependency lacks AOT metadata.

## Core mutation testing (verification only)

The .NET 10 verification lane runs [dotnet-stryker 5.2.0](https://www.nuget.org/packages/dotnet-stryker/5.2.0)
from nuget.org under Apache-2.0. The archive identifies Stryker.NET revision
`66294b6cc0c2e924fa03e974d62c09b9ed82c6da`. On 2026-12-12, NuGet verified its
repository signature, and the downloaded and installed archives matched catalog
SHA-512 `aL9m7S26BwxlK9Ky0M4XLVfndgWzBlkH3HqwZ1lF+inunURRAu1jTpgj4m6q1BF1KeA8dNlgEh2pYEzasOVUdw==`.

The exact tool closure is recorded in `tools/net10.0/any/Stryker.CLI.deps.json`
inside that archive (SHA-256 `2bd067ffc43620826736563f719793c12d4e0c4c1b3b347de3cf44df487c9ab3`).
The 77 package entries were reviewed against their versioned NuGet metadata
and referenced licenses.

| Bundled dependencies | License |
|---|---|
| AWSSDK.Core, AWSSDK.Extensions.Numerics, AWSSDK.S3, McMaster.Extensions.CommandLineUtils, all six NuGet packages, all eight Serilog packages and Stryker.Regex.Parser | Apache-2.0 |
| LibGit2Sharp.NativeBinaries 2.0.324 | GPL-2.0-only with the libgit2 linking exception and additional bundled notices in `libgit2/libgit2.license.txt` |
| Remaining 57 packages, including LibGit2Sharp 0.32.0 and DotNet.Glob 3.1.3 | MIT |

Use is limited to running the unmodified tool on development and CI hosts.
SecretKit packages contain no tool binaries or mutation reports. Redistribution
of a tool bundle or runner image requires separate review of license, notice,
attribution and corresponding-source obligations, including the native payload.

## Nonpackable notification authentication verification

Reviewed on 2026-10-31: Microsoft.IdentityModel.JsonWebTokens **8.23.0** was
selected only by the Azure conformance host and its source-linked, nonpackable
installed consumer. No shipped SecretKit package or Core contract gained this
dependency. At that review the consumer selected seven original SecretKit
packages; the validation library was a separate fixture dependency.

The restored `net10.0` validation closure adds JsonWebTokens, Tokens, Logging and
Abstractions at **8.23.0**, plus Microsoft.Bcl.Cryptography **10.0.2**.
Abstractions replaces the conformance host's previously resolved 8.14.0.
Existing Microsoft.Extensions.Logging.Abstractions satisfies the Tokens
dependency; no separate logging provider is enabled by this selection.

All five restored nuspecs declare **MIT** and Microsoft Corporation copyright.
The four IdentityModel nuspecs identify `AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet`
revision `8b16f418b3d587416d293e9ba34c5d310781cdb3`; Cryptography identifies
`dotnet/dotnet` revision `44525024595742ebe09023abe709df51de65009b`.
Their installed `.nupkg.metadata` records nuget.org; exact versions and content
hashes are recorded in the restore-generated conformance `packages.lock.json`.
Retain the Microsoft attribution and MIT permission/warranty text below when
redistributing these components. This admits the test/fixture dependency under
its own terms, not vendor implementation source, native sender enrollment,
signature verification of the package archive, or publication authority.

Reviewed on 2026-12-10: for
[GHSA-jhxf-6qff-p2jg](https://github.com/advisories/GHSA-jhxf-6qff-p2jg),
the nonpackable Azure conformance host directly selects the patched standalone
Microsoft.Bcl.Cryptography **10.0.16** via a private project-local CPM override.
The [next IdentityModel release, 8.25.0](https://www.nuget.org/packages/Microsoft.IdentityModel.Tokens/8.25.0),
still requests 10.0.2; changing the IdentityModel family would not resolve the
advisory. The conformance lock changes only the Cryptography entry; its
`net10.0` package group adds no dependencies. The nonpackable installed
consumer fixture also privately selects 10.0.16: it restores independently
from the conformance host and otherwise resolves 10.0.2. Neither pin changes
shipped package dependencies or updates the host's shared runtime.

The [nuget.org archive](https://www.nuget.org/packages/Microsoft.Bcl.Cryptography/10.0.16)
declares MIT, Microsoft Corporation copyright, and `dotnet/dotnet` revision
`70751fcf866e05a69b085a8d9e233b5da81aef80`. Native NuGet verification passed
for both Microsoft author and nuget.org repository signatures; its verified
content hash matches the restored metadata and conformance lock.
Archive SHA-256: `9402875f0eb9fb8c4a314b33f69e4046dd471fb163a6869a5948e5f9ac11d97b`.
Preserve the Microsoft attribution and MIT terms below and the bundled
`THIRD-PARTY-NOTICES.TXT` (SHA-256
`30223b42688d7bd349b4dcf0008ee14b4f2364a6a7fc504ee2e4276f873c7e20`)
if redistributing the archive. This selection neither services the installed
shared runtime nor qualifies any self-contained deployment.

## Historical four-package local runtime closure

This section records October–November 2026 observations, not the current
five-package local profile or nine-package release graph. Refit and ReactiveUI
entries below are historical; they are no longer in the source locks.

### Explicit dependency injection registration

Reviewed 2026-11-01: Hosting now directly selects
Microsoft.Extensions.DependencyInjection.Abstractions **10.0.12**, previously
transitive in the same runtime closure. The nonpackable Hosting test project
also directly selects Microsoft.Extensions.DependencyInjection **10.0.12** to
exercise real container disposal. This does not add the full Generic Host or
ASP.NET framework to the library.

Both installed NuGet nuspecs declare MIT, Microsoft Corporation copyright and
`dotnet/dotnet` revision `95017c711e6afc1085133d440e42b4bd78155701`.
Retain their attribution and MIT/runtime notice payloads recorded below.
Exact direct/transitive roles and content hashes belong to tool-generated locks;
metadata review does not establish advisory clearance or publication authority.

### Generic Host worker application closure

The nonpackable `samples/Infisical.WorkerDemo` separately pins
Microsoft.Extensions.Hosting 10.0.12. Reviewed on 2026-10-24 against its
tool-generated `packages.lock.json`, restored nuspecs, `.nupkg.metadata` source
and matching content hashes: the `net10.0` app has three SecretKit packages
(Core, Infisical, Hosting) and 33 external packages. This does not add a
dependency to a shipped SDK library or weaken minimal/configuration/hosting/full
installed-profile witnesses. DemoProcess checks a separate exact worker graph.

Beyond the four-package closure recorded below, the app adds the following
19 exact packages, all version **10.0.12**, all declaring **MIT**:

- Microsoft.Extensions.Hosting.
- Microsoft.Extensions.Configuration.Binder, .CommandLine,
  .EnvironmentVariables, .FileExtensions, .Json and .UserSecrets.
- Microsoft.Extensions.DependencyInjection and Microsoft.Extensions.Diagnostics.
- Microsoft.Extensions.FileProviders.Physical and Microsoft.Extensions.FileSystemGlobbing.
- Microsoft.Extensions.Logging, .Configuration, .Console, .Debug, .EventLog
  and .EventSource.
- Microsoft.Extensions.Options.ConfigurationExtensions.
- System.Diagnostics.EventLog.

Their nuspecs identify Microsoft Corporation as copyright owner and
`dotnet/dotnet` revision `95017c711e6afc1085133d440e42b4bd78155701`;
installed metadata records nuget.org. Retain the Microsoft attribution and
complete MIT permission/warranty text below for these components as well.
Every added package's `THIRD-PARTY-NOTICES.TXT` has the existing .NET Runtime
payload hash `6d15e10a101c6bfff2ab4429ed061bf76c456fc4b23ad6b03e0d0f8377148a21`.
The retained HealthChecks.Abstractions dependency still carries its distinct
ASP.NET notice payload. Preserve both full legal payloads and original archives
when distributing the app or its local dependency feed. Transitive logger and
configuration assemblies being installed does not mean their providers are
enabled: the worker uses a bare HostBuilder and clears logger providers.

This is metadata/license/notice admission for local evaluation, not advisory
clearance, signature verification or permission to publish. The remaining
distribution checks below still apply.

### SDK closure evidence

Reviewed on 2026-10-24 for `net10.0` only: `SecretKit.Core`,
`SecretKit.Infisical`, `SecretKit.Extensions.Configuration` and
`SecretKit.Extensions.Hosting`. Evidence is their checked-in
`src/<project>/packages.lock.json`, existing `obj/project.assets.json` runtime
selections, and installed NuGet `.nuspec`, `.nupkg.metadata`, license and notice
files. Installed metadata records nuget.org as the source; its `contentHash`
values match the corresponding locks. No dependency was upgraded or lock edited.
This is a metadata/notice review, not fresh restore, signature verification,
vulnerability clearance or inspection of a newly packed SecretKit archive.

All 14 external packages below declare MIT. The distribution decision is to
retain these exact dependencies under their own terms for local evaluation,
carrying their copyright, permission and warranty notices. SecretKit's
first-party MIT license does not replace those notices.

| Exact package | Role in the selected runtime closure | Retained legal evidence |
| --- | --- | --- |
| Refit 16.3.0 | Direct Infisical dependency; also reached through Hosting | `LICENSE/LICENSE`, including original GitHub attribution |
| ReactiveUI.Primitives 8.2.0 | Refit transitive | `LICENSE/LICENSE` |
| ReactiveUI.Primitives.Core 8.2.0 | ReactiveUI.Primitives transitive | `LICENSE/LICENSE` |
| ReactiveUI.Disposables 8.2.0 | ReactiveUI.Primitives and Primitives.Core transitive | `LICENSE/LICENSE` |
| Microsoft.Extensions.Configuration 10.0.12 | Direct Configuration dependency | MIT expression and runtime notice payload below |
| Microsoft.Extensions.Configuration.Abstractions 10.0.12 | Configuration and Hosting transitive | MIT expression and runtime notice payload below |
| Microsoft.Extensions.Primitives 10.0.12 | Configuration and Hosting transitive | MIT expression and runtime notice payload below |
| Microsoft.Extensions.Hosting.Abstractions 10.0.12 | Direct Hosting dependency | MIT expression and runtime notice payload below |
| Microsoft.Extensions.Diagnostics.HealthChecks 10.0.12 | Direct Hosting dependency for opt-in health check registration | MIT expression and distinct ASP.NET notice payload below |
| Microsoft.Extensions.Diagnostics.HealthChecks.Abstractions 10.0.12 | Hosting transitive | MIT expression and distinct ASP.NET notice payload below |
| Microsoft.Extensions.DependencyInjection.Abstractions 10.0.12 | Hosting transitive | MIT expression and runtime notice payload below |
| Microsoft.Extensions.Diagnostics.Abstractions 10.0.12 | Hosting transitive | MIT expression and runtime notice payload below |
| Microsoft.Extensions.FileProviders.Abstractions 10.0.12 | Hosting transitive | MIT expression and runtime notice payload below |
| Microsoft.Extensions.Logging.Abstractions 10.0.12 | Hosting transitive | MIT expression and runtime notice payload below |
| Microsoft.Extensions.Options 10.0.12 | Hosting transitive through Diagnostics.Abstractions | MIT expression and runtime notice payload below |

Core's selected runtime graph has no external packages. Configuration references Core,
not Infisical. Hosting references Core and Infisical, so its selected closure
also includes Refit and all three ReactiveUI packages. Other-framework
dependencies in the upstream nuspecs are not additions to this `net10.0` graph.
Azure, management, test tooling, and the .NET runtime itself are outside this
four-package dependency decision; their separate distribution gates remain.

### Exact-version source identities

The installed nuspecs identify these upstream repositories and revisions:

- Refit 16.3.0: `reactiveui/refit`,
  `053873c309b518d21aa128c246ff8c8b2e38bed4`.
- ReactiveUI.Primitives, ReactiveUI.Primitives.Core and ReactiveUI.Disposables
  8.2.0: `reactiveui/Primitives`,
  `2a8b66d0a18ce590e2551e9fcafbaf55b34f40e5`.
- All ten Microsoft.Extensions packages 10.0.12 above: `dotnet/dotnet`,
  `95017c711e6afc1085133d440e42b4bd78155701`.

These are package metadata identities, not evidence that vendor implementation
was read or incorporated into SecretKit. Only dependency metadata and legal
files were inspected for this update.

### Copyright and MIT permission notice

Retain the following attributions with the MIT permission and warranty text
below when distributing the corresponding components or substantial portions:

- Refit 16.3.0: Copyright (c) ReactiveUI and contributors 2012 - 2026.
  All rights reserved.
- Original Refit attribution: Copyright (c) 2012 GitHub.
  Original author: Anna Betts, at GitHub in 2012. The current license retains
  this original attribution; the current maintainer notice does not replace it.
- ReactiveUI.Primitives, ReactiveUI.Primitives.Core and ReactiveUI.Disposables
  8.2.0: Copyright (c) 2019-2026 ReactiveUI Association Incorporated.
- Microsoft.Extensions packages 10.0.12 listed above:
  Copyright (c) Microsoft Corporation. All rights reserved.
- Microsoft.IdentityModel.JsonWebTokens, Tokens, Logging and Abstractions
  8.23.0, and Microsoft.Bcl.Cryptography 10.0.16:
  Copyright (c) Microsoft Corporation. All rights reserved.

The following MIT text applies to each of those attributions:

```text
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### Microsoft bundled notice retention

Each listed Microsoft package contains `THIRD-PARTY-NOTICES.TXT`. The nine
packages other than HealthChecks.Abstractions carry identical .NET Runtime
notice bytes; HealthChecks.Abstractions carries a different ASP.NET notice
payload. SHA-256 identities of the installed files are:

| Notice payload | SHA-256 |
| --- | --- |
| .NET Runtime, nine packages | `6d15e10a101c6bfff2ab4429ed061bf76c456fc4b23ad6b03e0d0f8377148a21` |
| ASP.NET, HealthChecks.Abstractions | `307d014f65d8482314f1400ddeae7a0cbabb96c2207bcc77f6233cc10588e5d9` |

These are upstream umbrella notices, not a claim that every component they
mention is linked into each selected assembly. Preserve each dependency's
unmodified `.nupkg` and its legal files when bundling a local feed. If assemblies
are extracted or repackaged, carry both complete notice payloads with the
distribution, alongside the MIT attributions and permission text above. This
summary and the hashes do not replace the upstream notice files. Do not discard
the distinct HealthChecks notice as a duplicate or replace third-party terms
with SecretKit's first-party MIT declaration.

## Optional HTTP read resilience (2026-11-29)

Microsoft.Extensions components below use MIT (Microsoft Corporation; permission text above). For 10.0.13 retain the Runtime and ASP.NET umbrella notices identified above when redistributing assemblies. The net10.0 Hosting lock records NuGet content hashes. Separately, these are SHA-512 identities of the restored archive bytes:

```text
Microsoft.Extensions.DependencyInjection.Abstractions 10.0.13 sqnzVqf7TBGwINY7FQdWkE76L+wjOJlTLo6Z+CW9oeiWATGt7c8sT2yLt0nTNiACtS75XgX99Q7bFLlMDt9KMw==
Microsoft.Extensions.Hosting.Abstractions 10.0.13 sIv6+ZPe3wdZsSUBYqs6Tk01lEo4AxUotvIg6eS+ZTRR6ZR4thgo48OhmouAmOMzQRnYX8s1VIgQaswR4f0b4Q==
Microsoft.Extensions.Http.Resilience 10.11.1 XIhQKr1PCOR5OClfjEv4lvlMifOyuCOukjCZdxxYv0D4HUHC6UEJGmTPBrN1s6x5oFMCg3B3nyt0dX3cU4ZU4w==
Microsoft.Extensions.AmbientMetadata.Application 10.11.1 Xp1xLj6mSBBf0RLE1v8ljNrB0qyGrTsEha2BhxC1s5FzCUj5cns90HeGa7tz4PhmA/hGVBpr6Lu5iz/FS0V0SA==
Microsoft.Extensions.Compliance.Abstractions 10.11.1 DO4XRJHUqsUa2VLBoIgyZGr0puGH3TOKd71jb1QaKH4l0zLH0CehqhGAnH5XULSWImQPLlM/ffGq+5ZequUXCQ==
Microsoft.Extensions.Configuration.Abstractions 10.0.13 1yn/u+lXwUUfASntZD0ztNL/Imj2E8UMuaEpLD6nwO1x4KjDHHyn77bMeauqsOFxTRyCw0/zKBZpJs48wh5+FA==
Microsoft.Extensions.Configuration.Binder 10.0.13 EV7HcsfpTYvk5KJWQLK/tnIrD+RgSW+L2XOWCcUUTdT0FaVU3DewbHEosW8TypMaLTcxcEY+7C2udAgczL4w2w==
Microsoft.Extensions.DependencyInjection.AutoActivation 10.11.1 pdQrvOcRdZXUbM5MJNazQap/FUrpjHtNykxaHTK1vyiZa7+kg0TzASdF3PvUMF9sMaO2RPAVN1D0YeG4QECTXA==
Microsoft.Extensions.Diagnostics 10.0.13 ET3/5TB3aaYcbNElvTMqB8fHAx8mDKlhvfRSw2Dc8jbIxWK3+1rjOr2zX14HHZaePlHFF+sXwEqc9r/gFvxOng==
Microsoft.Extensions.Diagnostics.Abstractions 10.0.13 7cyZJ1A/FdDhSJw2LpFlKMilU367LodDpkvRlIi1hyaeOWD70Nooh8T99H+Iv6M9bYNn4SVPnnhBCZD47pW13A==
Microsoft.Extensions.Diagnostics.ExceptionSummarization 10.11.1 3BMSRADygnTc9FQoHsTKuEQieevZ6Wx//q8qCvcBXNHOFhYMI/mYAB/DgBQEPImYDA1Zi7TjmsG9Rv292QO9NA==
Microsoft.Extensions.FileProviders.Abstractions 10.0.13 vg2s8hHME+9qRW1QxI392RvwLBbW/CfT+werLG1hwdxi+Za+BbrxEENbZaFChL7hrRCQ65NcZEcrqve7aK1UmQ==
Microsoft.Extensions.Http 10.0.13 oYzuk2YTw/BySeqjR8SXjrDfZ9HyCozunm8/u4ecwfJW9hxgoQjj3jInuIcPzmsljAyn54BImHWT1/Ip5U9xkw==
Microsoft.Extensions.Http.Diagnostics 10.11.1 6weqCo14G6ozulf1C/Oq+YO2P63+wDO8aZHMzXMiTtJMijJS/q++7rX8rNvIHubNOP34/BBd0BXzn7WgHenapQ==
Microsoft.Extensions.Logging 10.0.13 6//Y/KXdzFQ99xq61NZwGvAg1oEJNmwhOg37LuZIQ5VJYlL0TB/x5ycrx5hQuVOSZ00JdUwGfnwvf2KW10QJ3Q==
Microsoft.Extensions.Logging.Abstractions 10.0.13 Y3oe2I5CEKRytcK6YOWFZJJOFFykrc9GmjSMWJ+Em0Z1XGGOMXE0Z+5xWmeEoc2pZHGz50YDFvosOaYypYerxA==
Microsoft.Extensions.Logging.Configuration 10.0.13 u6yj+3XsscuFKV7nJi720z7xiaIV5KTuUFbbPIl+xZnKoB7mqi263dnXpV6s3VWam3yrdEc5P6zp8l9Hhm9F2w==
Microsoft.Extensions.ObjectPool 10.0.13 cnXaKW91GYPAlABL8bWAd0txwY4asVSm2MOp4gLyyH6M3DC9DpNryR1c4RNdLprutiD6WSEHVNtoHydx96XqVg==
Microsoft.Extensions.Options 10.0.13 8nXqNCDJgjg1y1DXwRFmUjbddUpvR+lKgyo7GOLP/4g4jTP0OqTDqJnZhF+hWkkL48Kh3C2PgDCN25c2ttyxcA==
Microsoft.Extensions.Options.ConfigurationExtensions 10.0.13 I/T3TSBumSCRfP6UeeRcGv5H39D4nM0AmhBFM+LMsvPTg5lCQ2+PuAuBMcaLpw9Jcloe+0xXkbrP/wxKM9bwuw==
Microsoft.Extensions.Primitives 10.0.13 gBWYLF7cPvAbIkhm58A7a2/1g2KsRX3Sy07IOkpAdBMtpTswZrki4DSxisdfSBOIA/JyM8MpL9GSmeEbfAk5lg==
Microsoft.Extensions.Resilience 10.11.1 a35YKyoQOqUmyxCwl651DeRbNJkUw5paByR+mKVYbft2bAmmfjIYrIAM6YifyzWTPAI3Bl/2kuzmehhfZaVlVA==
Microsoft.Extensions.Telemetry 10.11.1 gWZ3qCu3NprnTD8d0YkGzyJLCdKgawA1N2k1ocCG1m04ld1UvhAwq72vyoJaR61VSU8hCURLDl7tyXaobp5KKw==
Microsoft.Extensions.Telemetry.Abstractions 10.11.1 cXvAbEa3vjvaV91i6ftgfj+EdlgjNKKko70z7WO8YVpO46grduJKoGMGDwCX2Q893wL3UXzjJ5y2W2mScjIXYQ==
Polly.Core 8.6.6 N6rd+nik0C09YR9wItcsFNFN8HSHxQ7+x+/lU7zIdG8KlSpo3IHs/ijIblEus8mPcJ92kL/Sdt/ViboYiFXxmw==
Polly.Extensions 8.4.2 BG6kei2BTU0veYirm84tRCI8FEq24Zo9JexWdzU+oFyYKUQPkXyKCfyygwgTOz4KXzxeHTPe1HvOGhuQQmOaQQ==
Polly.RateLimiting 8.4.2 6AMnfwK1I25jb3JMpkcHkfWElHA4S1+mCNmQgXVTJZX+AySxasV3v8xCwEeVHSZalAM6Ywv0RM50o38rLa0Cig==
System.Threading.RateLimiting 8.0.0 ixhwz8JQm1n+6qf8WzbMMfhBAT51Kq0U/71YGhR2bGyDnDERdGbmQF6A8HDwpkp+ntVie832Yiz9xmPs63OPKA==
Microsoft.Extensions.Configuration 10.0.13 qL83vRaljmu8SJUWaEtVLNCLHb01vUi2pS7FL9Q05hcu5pFu7SKdTEhKIyZErhDfwhFT5Vy9ga54QWRd//cZTw==
Microsoft.Extensions.DependencyInjection 10.0.13 OcGo3d8uimoqH/jTbvu/T31v64F3EDnhLuHA2bw4rF/b4d3oruiAQ+qT30BAwtGNyYWLKMAAagcezJy0RX0lKg==
```

Reviewed offline on 2026-12-03: Hosting directly selects Polly.Core 8.6.6
for the validator synchronization fix documented in Polly 8.5.1. The cached
nuget.org archive's nuspec records App vNext revision
`016dd909db880b9d8d07954ff5f4ea3cc1e11c67` and BSD-3-Clause. The `net8.0`
asset group selected by `net10.0` adds no dependencies. Polly.Extensions and
Polly.RateLimiting remain at 8.4.2. The NuGet content hash for Polly.Core is
`lCBL9mmhF9TZxHG3beVRkyjlLohkIC464xIAq7J7Y59C+z42hmsdUaeCKl2SIAYertOUU5TeBXyQDLDQGIKePQ==`.
The bundled `LICENSE` has SHA-256
`eae3ccee9064911010c23fe3d3c9fca687a6631f8452bfb11b939afbc89ba5a0`.
Retain it with the original package when redistributing. Offline metadata
and hash checks do not establish current advisory or signature clearance.

Polly.Core 8.6.6, Polly.Extensions 8.4.2 and Polly.RateLimiting 8.4.2 use BSD-3-Clause:

Copyright (c) 2015-2025, App vNext (Polly.Core bundled license)

Copyright (c) 2024, App vNext

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

System.Threading.RateLimiting 8.0.0 carries these distinct license and umbrella notice texts (not a claim that every listed component is linked):

~~~~text
The MIT License (MIT)

Copyright (c) .NET Foundation and Contributors

All rights reserved.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

.NET Runtime uses third-party libraries or other resources that may be
distributed under licenses different than the .NET Runtime software.

In the event that we accidentally failed to list a required notice, please
bring it to our attention. Post an issue or email us:

           dotnet@microsoft.com

The attached notices are provided for information only.

License notice for ASP.NET
-------------------------------

Copyright (c) .NET Foundation. All rights reserved.
Licensed under the Apache License, Version 2.0.

Available at
https://github.com/dotnet/aspnetcore/blob/main/LICENSE.txt

License notice for Slicing-by-8
-------------------------------

http://sourceforge.net/projects/slicing-by-8/

Copyright (c) 2004-2006 Intel Corporation - All Rights Reserved


This software program is licensed subject to the BSD License,  available at
http://www.opensource.org/licenses/bsd-license.html.


License notice for Unicode data
-------------------------------

https://www.unicode.org/license.html

Copyright © 1991-2022 Unicode, Inc. All rights reserved.
Distributed under the Terms of Use in https://www.unicode.org/copyright.html.

Permission is hereby granted, free of charge, to any person obtaining
a copy of the Unicode data files and any associated documentation
(the "Data Files") or Unicode software and any associated documentation
(the "Software") to deal in the Data Files or Software
without restriction, including without limitation the rights to use,
copy, modify, merge, publish, distribute, and/or sell copies of
the Data Files or Software, and to permit persons to whom the Data Files
or Software are furnished to do so, provided that either
(a) this copyright and permission notice appear with all copies
of the Data Files or Software, or
(b) this copyright and permission notice appear in associated
Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT OF THIRD PARTY RIGHTS.
IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS
NOTICE BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL
DAMAGES, OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE,
DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER
TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
PERFORMANCE OF THE DATA FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder
shall not be used in advertising or otherwise to promote the sale,
use or other dealings in these Data Files or Software without prior
written authorization of the copyright holder.

License notice for Zlib
-----------------------

https://github.com/madler/zlib
https://zlib.net/zlib_license.html

/* zlib.h -- interface of the 'zlib' general purpose compression library
  version 1.2.13, October 13th, 2022

  Copyright (C) 1995-2022 Jean-loup Gailly and Mark Adler

  This software is provided 'as-is', without any express or implied
  warranty.  In no event will the authors be held liable for any damages
  arising from the use of this software.

  Permission is granted to anyone to use this software for any purpose,
  including commercial applications, and to alter it and redistribute it
  freely, subject to the following restrictions:

  1. The origin of this software must not be misrepresented; you must not
     claim that you wrote the original software. If you use this software
     in a product, an acknowledgment in the product documentation would be
     appreciated but is not required.
  2. Altered source versions must be plainly marked as such, and must not be
     misrepresented as being the original software.
  3. This notice may not be removed or altered from any source distribution.

  Jean-loup Gailly        Mark Adler
  jloup@gzip.org          madler@alumni.caltech.edu

*/

License notice for Mono
-------------------------------

http://www.mono-project.com/docs/about-mono/

Copyright (c) .NET Foundation Contributors

MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software  and associated documentation files (the Software), to deal
in the Software without restriction,  including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense,  and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so,  subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

License notice for International Organization for Standardization
-----------------------------------------------------------------

Portions (C) International Organization for Standardization 1986:
     Permission to copy in any form is granted for use with
     conforming SGML systems and applications as defined in
     ISO 8879, provided this notice is included in all copies.

License notice for Intel
------------------------

"Copyright (c) 2004-2006 Intel Corporation - All Rights Reserved

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
this list of conditions and the following disclaimer in the documentation
and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

License notice for Xamarin and Novell
-------------------------------------

Copyright (c) 2015 Xamarin, Inc (http://www.xamarin.com)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.

Copyright (c) 2011 Novell, Inc (http://www.novell.com)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.

Third party notice for W3C
--------------------------

"W3C SOFTWARE AND DOCUMENT NOTICE AND LICENSE
Status: This license takes effect 13 May, 2015.
This work is being provided by the copyright holders under the following license.
License
By obtaining and/or copying this work, you (the licensee) agree that you have read, understood, and will comply with the following terms and conditions.
Permission to copy, modify, and distribute this work, with or without modification, for any purpose and without fee or royalty is hereby granted, provided that you include the following on ALL copies of the work or portions thereof, including modifications:
The full text of this NOTICE in a location viewable to users of the redistributed or derivative work.
Any pre-existing intellectual property disclaimers, notices, or terms and conditions. If none exist, the W3C Software and Document Short Notice should be included.
Notice of any changes or modifications, through a copyright statement on the new code or document such as "This software or document includes material copied from or derived from [title and URI of the W3C document]. Copyright © [YEAR] W3C® (MIT, ERCIM, Keio, Beihang)."
Disclaimers
THIS WORK IS PROVIDED "AS IS," AND COPYRIGHT HOLDERS MAKE NO REPRESENTATIONS OR WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO, WARRANTIES OF MERCHANTABILITY OR FITNESS FOR ANY PARTICULAR PURPOSE OR THAT THE USE OF THE SOFTWARE OR DOCUMENT WILL NOT INFRINGE ANY THIRD PARTY PATENTS, COPYRIGHTS, TRADEMARKS OR OTHER RIGHTS.
COPYRIGHT HOLDERS WILL NOT BE LIABLE FOR ANY DIRECT, INDIRECT, SPECIAL OR CONSEQUENTIAL DAMAGES ARISING OUT OF ANY USE OF THE SOFTWARE OR DOCUMENT.
The name and trademarks of copyright holders may NOT be used in advertising or publicity pertaining to the work without specific, written prior permission. Title to copyright in this work will at all times remain with copyright holders."

License notice for Bit Twiddling Hacks
--------------------------------------

Bit Twiddling Hacks

By Sean Eron Anderson
seander@cs.stanford.edu

Individually, the code snippets here are in the public domain (unless otherwise
noted) — feel free to use them however you please. The aggregate collection and
descriptions are © 1997-2005 Sean Eron Anderson. The code and descriptions are
distributed in the hope that they will be useful, but WITHOUT ANY WARRANTY and
without even the implied warranty of merchantability or fitness for a particular
purpose.

License notice for Brotli
--------------------------------------

Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.  IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.

compress_fragment.c:
Copyright (c) 2011, Google Inc.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

    * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
    * Neither the name of Google Inc. nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
""AS IS"" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

decode_fuzzer.c:
Copyright (c) 2015 The Chromium Authors. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google Inc. nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
""AS IS"" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE."

License notice for Json.NET
-------------------------------

https://github.com/JamesNK/Newtonsoft.Json/blob/master/LICENSE.md

The MIT License (MIT)

Copyright (c) 2007 James Newton-King

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

License notice for vectorized base64 encoding / decoding
--------------------------------------------------------

Copyright (c) 2005-2007, Nick Galbreath
Copyright (c) 2013-2017, Alfred Klomp
Copyright (c) 2015-2017, Wojciech Mula
Copyright (c) 2016-2017, Matthieu Darbois
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

- Redistributions of source code must retain the above copyright notice,
  this list of conditions and the following disclaimer.

- Redistributions in binary form must reproduce the above copyright
  notice, this list of conditions and the following disclaimer in the
  documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

License notice for vectorized hex parsing
--------------------------------------------------------

Copyright (c) 2022, Geoff Langdale
Copyright (c) 2022, Wojciech Mula
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

- Redistributions of source code must retain the above copyright notice,
  this list of conditions and the following disclaimer.

- Redistributions in binary form must reproduce the above copyright
  notice, this list of conditions and the following disclaimer in the
  documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

License notice for RFC 3492
---------------------------

The punycode implementation is based on the sample code in RFC 3492

Copyright (C) The Internet Society (2003).  All Rights Reserved.

This document and translations of it may be copied and furnished to
others, and derivative works that comment on or otherwise explain it
or assist in its implementation may be prepared, copied, published
and distributed, in whole or in part, without restriction of any
kind, provided that the above copyright notice and this paragraph are
included on all such copies and derivative works.  However, this
document itself may not be modified in any way, such as by removing
the copyright notice or references to the Internet Society or other
Internet organizations, except as needed for the purpose of
developing Internet standards in which case the procedures for
copyrights defined in the Internet Standards process must be
followed, or as required to translate it into languages other than
English.

The limited permissions granted above are perpetual and will not be
revoked by the Internet Society or its successors or assigns.

This document and the information contained herein is provided on an
"AS IS" basis and THE INTERNET SOCIETY AND THE INTERNET ENGINEERING
TASK FORCE DISCLAIMS ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING
BUT NOT LIMITED TO ANY WARRANTY THAT THE USE OF THE INFORMATION
HEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF
MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.

Copyright(C) The Internet Society 1997. All Rights Reserved.

This document and translations of it may be copied and furnished to others,
and derivative works that comment on or otherwise explain it or assist in
its implementation may be prepared, copied, published and distributed, in
whole or in part, without restriction of any kind, provided that the above
copyright notice and this paragraph are included on all such copies and
derivative works.However, this document itself may not be modified in any
way, such as by removing the copyright notice or references to the Internet
Society or other Internet organizations, except as needed for the purpose of
developing Internet standards in which case the procedures for copyrights
defined in the Internet Standards process must be followed, or as required
to translate it into languages other than English.

The limited permissions granted above are perpetual and will not be revoked
by the Internet Society or its successors or assigns.

This document and the information contained herein is provided on an "AS IS"
basis and THE INTERNET SOCIETY AND THE INTERNET ENGINEERING TASK FORCE
DISCLAIMS ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO
ANY WARRANTY THAT THE USE OF THE INFORMATION HEREIN WILL NOT INFRINGE ANY
RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR FITNESS FOR A
PARTICULAR PURPOSE.

License notice for Algorithm from RFC 4122 -
A Universally Unique IDentifier (UUID) URN Namespace
----------------------------------------------------

Copyright (c) 1990- 1993, 1996 Open Software Foundation, Inc.
Copyright (c) 1989 by Hewlett-Packard Company, Palo Alto, Ca. &
Digital Equipment Corporation, Maynard, Mass.
Copyright (c) 1998 Microsoft.
To anyone who acknowledges that this file is provided "AS IS"
without any express or implied warranty: permission to use, copy,
modify, and distribute this file for any purpose is hereby
granted without fee, provided that the above copyright notices and
this notice appears in all source code copies, and that none of
the names of Open Software Foundation, Inc., Hewlett-Packard
Company, Microsoft, or Digital Equipment Corporation be used in
advertising or publicity pertaining to distribution of the software
without specific, written prior permission. Neither Open Software
Foundation, Inc., Hewlett-Packard Company, Microsoft, nor Digital
Equipment Corporation makes any representations about the
suitability of this software for any purpose."

License notice for The LLVM Compiler Infrastructure (Legacy License)
--------------------------------------------------------------------

Developed by:

    LLVM Team

    University of Illinois at Urbana-Champaign

    http://llvm.org

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal with
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

    * Redistributions of source code must retain the above copyright notice,
      this list of conditions and the following disclaimers.

    * Redistributions in binary form must reproduce the above copyright notice,
      this list of conditions and the following disclaimers in the
      documentation and/or other materials provided with the distribution.

    * Neither the names of the LLVM Team, University of Illinois at
      Urbana-Champaign, nor the names of its contributors may be used to
      endorse or promote products derived from this Software without specific
      prior written permission.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.  IN NO EVENT SHALL THE
CONTRIBUTORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS WITH THE
SOFTWARE.

License notice for Bob Jenkins
------------------------------

By Bob Jenkins, 1996.  bob_jenkins@burtleburtle.net.  You may use this
code any way you wish, private, educational, or commercial.  It's free.

License notice for Greg Parker
------------------------------

Greg Parker     gparker@cs.stanford.edu     December 2000
This code is in the public domain and may be copied or modified without
permission.

License notice for libunwind based code
----------------------------------------

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

License notice for Printing Floating-Point Numbers (Dragon4)
------------------------------------------------------------

/******************************************************************************
  Copyright (c) 2014 Ryan Juckett
  http://www.ryanjuckett.com/

  This software is provided 'as-is', without any express or implied
  warranty. In no event will the authors be held liable for any damages
  arising from the use of this software.

  Permission is granted to anyone to use this software for any purpose,
  including commercial applications, and to alter it and redistribute it
  freely, subject to the following restrictions:

  1. The origin of this software must not be misrepresented; you must not
     claim that you wrote the original software. If you use this software
     in a product, an acknowledgment in the product documentation would be
     appreciated but is not required.

  2. Altered source versions must be plainly marked as such, and must not be
     misrepresented as being the original software.

  3. This notice may not be removed or altered from any source
     distribution.
******************************************************************************/

License notice for Printing Floating-point Numbers (Grisu3)
-----------------------------------------------------------

Copyright 2012 the V8 project authors. All rights reserved.
Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above
      copyright notice, this list of conditions and the following
      disclaimer in the documentation and/or other materials provided
      with the distribution.
    * Neither the name of Google Inc. nor the names of its
      contributors may be used to endorse or promote products derived
      from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

License notice for xxHash
-------------------------

xxHash - Extremely Fast Hash algorithm
Header File
Copyright (C) 2012-2021 Yann Collet

BSD 2-Clause License (https://www.opensource.org/licenses/bsd-license.php)

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
     notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
     copyright notice, this list of conditions and the following disclaimer
     in the documentation and/or other materials provided with the
     distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

You can contact the author at:
  - xxHash homepage: https://www.xxhash.com
  - xxHash source repository: https://github.com/Cyan4973/xxHash

License notice for Berkeley SoftFloat Release 3e
------------------------------------------------

https://github.com/ucb-bar/berkeley-softfloat-3
https://github.com/ucb-bar/berkeley-softfloat-3/blob/master/COPYING.txt

License for Berkeley SoftFloat Release 3e

John R. Hauser
2018 January 20

The following applies to the whole of SoftFloat Release 3e as well as to
each source file individually.

Copyright 2011, 2012, 2013, 2014, 2015, 2016, 2017, 2018 The Regents of the
University of California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions, and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright
    notice, this list of conditions, and the following disclaimer in the
    documentation and/or other materials provided with the distribution.

 3. Neither the name of the University nor the names of its contributors
    may be used to endorse or promote products derived from this software
    without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

License notice for xoshiro RNGs
--------------------------------

Written in 2018 by David Blackman and Sebastiano Vigna (vigna@acm.org)

To the extent possible under law, the author has dedicated all copyright
and related and neighboring rights to this software to the public domain
worldwide. This software is distributed without any warranty.

See <http://creativecommons.org/publicdomain/zero/1.0/>.

License for fastmod (https://github.com/lemire/fastmod), ibm-fpgen (https://github.com/nigeltao/parse-number-fxx-test-data) and fastrange (https://github.com/lemire/fastrange)
--------------------------------------

   Copyright 2018 Daniel Lemire

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.

License for sse4-strstr (https://github.com/WojciechMula/sse4-strstr)
--------------------------------------

   Copyright (c) 2008-2016, Wojciech Mula
   All rights reserved.

   Redistribution and use in source and binary forms, with or without
   modification, are permitted provided that the following conditions are
   met:

   1. Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.

   2. Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions and the following disclaimer in the
      documentation and/or other materials provided with the distribution.

   THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
   IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
   TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
   PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
   HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
   SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
   TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
   PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
   LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
   NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
   SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

License notice for The C++ REST SDK
-----------------------------------

C++ REST SDK

The MIT License (MIT)

Copyright (c) Microsoft Corporation

All rights reserved.

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

License notice for MessagePack-CSharp
-------------------------------------

MessagePack for C#

MIT License

Copyright (c) 2017 Yoshifumi Kawai

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

License notice for lz4net
-------------------------------------

lz4net

Copyright (c) 2013-2017, Milosz Krajewski

All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

License notice for Nerdbank.Streams
-----------------------------------

The MIT License (MIT)

Copyright (c) Andrew Arnott

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

License notice for RapidJSON
----------------------------

Tencent is pleased to support the open source community by making RapidJSON available.

Copyright (C) 2015 THL A29 Limited, a Tencent company, and Milo Yip. All rights reserved.

Licensed under the MIT License (the "License"); you may not use this file except
in compliance with the License. You may obtain a copy of the License at

http://opensource.org/licenses/MIT

Unless required by applicable law or agreed to in writing, software distributed
under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
CONDITIONS OF ANY KIND, either express or implied. See the License for the
specific language governing permissions and limitations under the License.

License notice for DirectX Math Library
---------------------------------------

https://github.com/microsoft/DirectXMath/blob/master/LICENSE

                               The MIT License (MIT)

Copyright (c) 2011-2020 Microsoft Corp

Permission is hereby granted, free of charge, to any person obtaining a copy of this
software and associated documentation files (the "Software"), to deal in the Software
without restriction, including without limitation the rights to use, copy, modify,
merge, publish, distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice shall be included in all copies
or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT
HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF
CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE
OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

License notice for ldap4net
---------------------------

The MIT License (MIT)

Copyright (c) 2018 Alexander Chermyanin

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

License notice for vectorized sorting code
------------------------------------------

MIT License

Copyright (c) 2020 Dan Shechter

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

License notice for musl
-----------------------

musl as a whole is licensed under the following standard MIT license:

Copyright © 2005-2020 Rich Felker, et al.

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.


License notice for "Faster Unsigned Division by Constants"
------------------------------

Reference implementations of computing and using the "magic number" approach to dividing
by constants, including codegen instructions. The unsigned division incorporates the
"round down" optimization per ridiculous_fish.

This is free and unencumbered software. Any copyright is dedicated to the Public Domain.


License notice for mimalloc
-----------------------------------

MIT License

Copyright (c) 2019 Microsoft Corporation, Daan Leijen

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

License notice for The LLVM Project
-----------------------------------

Copyright 2019 LLVM Project

Licensed under the Apache License, Version 2.0 (the "License") with LLVM Exceptions;
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https://llvm.org/LICENSE.txt

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

License notice for Apple header files
-------------------------------------

Copyright (c) 1980, 1986, 1993
   The Regents of the University of California.  All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:
1. Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.
3. All advertising materials mentioning features or use of this software
   must display the following acknowledgement:
   This product includes software developed by the University of
   California, Berkeley and its contributors.
4. Neither the name of the University nor the names of its contributors
   may be used to endorse or promote products derived from this software
   without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
SUCH DAMAGE.

License notice for JavaScript queues
-------------------------------------

CREATIVE COMMONS CORPORATION IS NOT A LAW FIRM AND DOES NOT PROVIDE LEGAL SERVICES. DISTRIBUTION OF THIS DOCUMENT DOES NOT CREATE AN ATTORNEY-CLIENT RELATIONSHIP. CREATIVE COMMONS PROVIDES THIS INFORMATION ON AN "AS-IS" BASIS. CREATIVE COMMONS MAKES NO WARRANTIES REGARDING THE USE OF THIS DOCUMENT OR THE INFORMATION OR WORKS PROVIDED HEREUNDER, AND DISCLAIMS LIABILITY FOR DAMAGES RESULTING FROM THE USE OF THIS DOCUMENT OR THE INFORMATION OR WORKS PROVIDED HEREUNDER.

Statement of Purpose
The laws of most jurisdictions throughout the world automatically confer exclusive Copyright and Related Rights (defined below) upon the creator and subsequent owner(s) (each and all, an "owner") of an original work of authorship and/or a database (each, a "Work").
Certain owners wish to permanently relinquish those rights to a Work for the purpose of contributing to a commons of creative, cultural and scientific works ("Commons") that the public can reliably and without fear of later claims of infringement build upon, modify, incorporate in other works, reuse and redistribute as freely as possible in any form whatsoever and for any purposes, including without limitation commercial purposes. These owners may contribute to the Commons to promote the ideal of a free culture and the further production of creative, cultural and scientific works, or to gain reputation or greater distribution for their Work in part through the use and efforts of others.
For these and/or other purposes and motivations, and without any expectation of additional consideration or compensation, the person associating CC0 with a Work (the "Affirmer"), to the extent that he or she is an owner of Copyright and Related Rights in the Work, voluntarily elects to apply CC0 to the Work and publicly distribute the Work under its terms, with knowledge of his or her Copyright and Related Rights in the Work and the meaning and intended legal effect of CC0 on those rights.

1. Copyright and Related Rights. A Work made available under CC0 may be protected by copyright and related or neighboring rights ("Copyright and Related Rights"). Copyright and Related Rights include, but are not limited to, the following:
the right to reproduce, adapt, distribute, perform, display, communicate, and translate a Work;
moral rights retained by the original author(s) and/or performer(s);
publicity and privacy rights pertaining to a person's image or likeness depicted in a Work;
rights protecting against unfair competition in regards to a Work, subject to the limitations in paragraph 4(a), below;
rights protecting the extraction, dissemination, use and reuse of data in a Work;
database rights (such as those arising under Directive 96/9/EC of the European Parliament and of the Council of 11 March 1996 on the legal protection of databases, and under any national implementation thereof, including any amended or successor version of such directive); and
other similar, equivalent or corresponding rights throughout the world based on applicable law or treaty, and any national implementations thereof.
2. Waiver. To the greatest extent permitted by, but not in contravention of, applicable law, Affirmer hereby overtly, fully, permanently, irrevocably and unconditionally waives, abandons, and surrenders all of Affirmer's Copyright and Related Rights and associated claims and causes of action, whether now known or unknown (including existing as well as future claims and causes of action), in the Work (i) in all territories worldwide, (ii) for the maximum duration provided by applicable law or treaty (including future time extensions), (iii) in any current or future medium and for any number of copies, and (iv) for any purpose whatsoever, including without limitation commercial, advertising or promotional purposes (the "Waiver"). Affirmer makes the Waiver for the benefit of each member of the public at large and to the detriment of Affirmer's heirs and successors, fully intending that such Waiver shall not be subject to revocation, rescission, cancellation, termination, or any other legal or equitable action to disrupt the quiet enjoyment of the Work by the public as contemplated by Affirmer's express Statement of Purpose.
3. Public License Fallback. Should any part of the Waiver for any reason be judged legally invalid or ineffective under applicable law, then the Waiver shall be preserved to the maximum extent permitted taking into account Affirmer's express Statement of Purpose. In addition, to the extent the Waiver is so judged Affirmer hereby grants to each affected person a royalty-free, non transferable, non sublicensable, non exclusive, irrevocable and unconditional license to exercise Affirmer's Copyright and Related Rights in the Work (i) in all territories worldwide, (ii) for the maximum duration provided by applicable law or treaty (including future time extensions), (iii) in any current or future medium and for any number of copies, and (iv) for any purpose whatsoever, including without limitation commercial, advertising or promotional purposes (the "License"). The License shall be deemed effective as of the date CC0 was applied by Affirmer to the Work. Should any part of the License for any reason be judged legally invalid or ineffective under applicable law, such partial invalidity or ineffectiveness shall not invalidate the remainder of the License, and in such case Affirmer hereby affirms that he or she will not (i) exercise any of his or her remaining Copyright and Related Rights in the Work or (ii) assert any associated claims and causes of action with respect to the Work, in either case contrary to Affirmer's express Statement of Purpose.
4. Limitations and Disclaimers.
a. No trademark or patent rights held by Affirmer are waived, abandoned, surrendered, licensed or otherwise affected by this document.
b. Affirmer offers the Work as-is and makes no representations or warranties of any kind concerning the Work, express, implied, statutory or otherwise, including without limitation warranties of title, merchantability, fitness for a particular purpose, non infringement, or the absence of latent or other defects, accuracy, or the present or absence of errors, whether or not discoverable, all to the greatest extent permissible under applicable law.
c. Affirmer disclaims responsibility for clearing rights of other persons that may apply to the Work or any use thereof, including without limitation any person's Copyright and Related Rights in the Work. Further, Affirmer disclaims responsibility for obtaining any necessary consents, permissions or other rights required for any use of the Work.
d. Affirmer understands and acknowledges that Creative Commons is not a party to this document and has no duty or obligation with respect to this CC0 or use of the Work.


License notice for FastFloat algorithm
-------------------------------------
MIT License
Copyright (c) 2021 csFastFloat authors
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:
The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.
THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

License notice for MsQuic
--------------------------------------

Copyright (c) Microsoft Corporation.
Licensed under the MIT License.

Available at
https://github.com/microsoft/msquic/blob/main/LICENSE

License notice for m-ou-se/floatconv
-------------------------------

Copyright (c) 2020 Mara Bos <m-ou.se@m-ou.se>
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

License notice for code from The Practice of Programming
-------------------------------

Copyright (C) 1999 Lucent Technologies

Excerpted from 'The Practice of Programming
by Brian W. Kernighan and Rob Pike

You may use this code for any purpose, as long as you leave the copyright notice and book citation attached.

Notice for Euclidean Affine Functions and Applications to Calendar
Algorithms
-------------------------------

Aspects of Date/Time processing based on algorithm described in "Euclidean Affine Functions and Applications to Calendar
Algorithms", Cassio Neri and Lorenz Schneider. https://arxiv.org/pdf/2102.06959.pdf

License notice for amd/aocl-libm-ose
-------------------------------

Copyright (C) 2008-2020 Advanced Micro Devices, Inc. All rights reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:
1. Redistributions of source code must retain the above copyright notice,
   this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.
3. Neither the name of the copyright holder nor the names of its contributors
   may be used to endorse or promote products derived from this software without
   specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT,
INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA,
OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.

License notice for fmtlib/fmt
-------------------------------

Formatting library for C++

Copyright (c) 2012 - present, Victor Zverovich

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.
THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

License for Jb Evain
---------------------

Copyright (c) 2006 Jb Evain (jbevain@gmail.com)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included
in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.

--- Optional exception to the license ---

As an exception, if, as a result of your compiling your source code, portions
of this Software are embedded into a machine-executable object form of such
source code, you may redistribute such embedded portions in such object form
without including the above copyright and permission notices.


License for MurmurHash3
--------------------------------------

https://github.com/aappleby/smhasher/blob/master/src/MurmurHash3.cpp

MurmurHash3 was written by Austin Appleby, and is placed in the public
domain. The author hereby disclaims copyright to this source

License for Fast CRC Computation
--------------------------------------

https://github.com/intel/isa-l/blob/33a2d9484595c2d6516c920ce39a694c144ddf69/crc/crc32_ieee_by4.asm
https://github.com/intel/isa-l/blob/33a2d9484595c2d6516c920ce39a694c144ddf69/crc/crc64_ecma_norm_by8.asm

Copyright(c) 2011-2015 Intel Corporation All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:
  * Redistributions of source code must retain the above copyright
    notice, this list of conditions and the following disclaimer.
  * Redistributions in binary form must reproduce the above copyright
    notice, this list of conditions and the following disclaimer in
    the documentation and/or other materials provided with the
    distribution.
  * Neither the name of Intel Corporation nor the names of its
    contributors may be used to endorse or promote products derived
    from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

License for C# Implementation of Fast CRC Computation
-----------------------------------------------------

https://github.com/SixLabors/ImageSharp/blob/f4f689ce67ecbcc35cebddba5aacb603e6d1068a/src/ImageSharp/Formats/Png/Zlib/Crc32.cs

Copyright (c) Six Labors.
Licensed under the Apache License, Version 2.0.

Available at
https://github.com/SixLabors/ImageSharp/blob/f4f689ce67ecbcc35cebddba5aacb603e6d1068a/LICENSE
~~~~

### Standalone benchmarks

The optional nonpackable benchmark project uses BenchmarkDotNet 0.15.8 (MIT).
Its source directory contains the [tool provenance and license review](tests/Benchmarks/SecretKit.Benchmarks/Remediation/README.md#tool-provenance)
and a separate generated lock. The SDK packages do not depend on this runner.

### Remaining distribution checks

Historical audit results and a consumer fixture's `NuGetAudit=false` do not
establish current clearance. Candidate verification must separately record an advisory
query, for example
`dotnet package list --project SecretKit.slnx --include-transitive --vulnerable`,
without automatically changing dependencies.

The build operator must also inspect newly packed nuspecs and embedded
`README.md`/`THIRD-PARTY-NOTICES.md`, and verify that any redistributed dependency
archives or extracted assemblies retain the legal files described above.
Build targets embed each package's own README and this notice file; source metadata
inspection alone does not prove the contents of a future archive or local-feed
handoff.

## Repository verification tools

The [Gitleaks CLI v8.30.1](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1)
is an unmodified MIT-licensed local and CI tool, copyright © 2019 Zachary Rice.
[The scanner](eng/scan-secrets.sh) verifies the Linux x64 archive
digest. The CLI stays outside SDK packages.

The repository analyzers and their tests use [Roslyn](https://github.com/dotnet/roslyn)
under MIT. The compiler and C# Workspaces packages use version 5.0.0, with
Microsoft.CodeAnalysis.Analyzers 3.11.0. Only the diagnostic assembly loads
in the SDK compiler. These tools add no consumer runtime dependencies.
