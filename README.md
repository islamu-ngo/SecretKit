<a name="readme-top"></a>

<div align="center">

<img src="assets/images/adopters/ISLAMU/islamu-logo-text-only-v2.png" alt="ISLAMU logo" width="200" />

# ISLAMU SecretKit

**Secrets your .NET application holds on purpose — never by accident.**

.NET 10 libraries for explicit, disposable secret access through Infisical and Azure Key Vault.

**No ambient credentials · No hidden cache · No mutation replay**

> 🚧 **Development preview — not ready for production, not publicly published, and APIs may break.** Local tests and packages do not establish live provider conformance. Read the [current preview](docs/public/current-preview.md) before adopting an operation.

[![Credential-free verification][ci-shield]][ci-link]
[![License][license-shield]][license-link]
[![.NET 10][dotnet-shield]][dotnet-link]
[![Packages][packages-shield]](#packages)
[![Status][status-shield]](#about-secretkit)
[![Last commit][commit-shield]][commit-link]
[![Discord][discord-shield]][discord-link]

[Quick start](#quick-start) · [Packages](#packages) · [Provider support](#provider-support) · [Security](#security-and-ownership) · [Contributing](#contributing)

</div>

## About SecretKit

SecretKit gives a .NET application a way to use confidential values without
turning each read into a long-lived configuration string. You select a provider
client and credentials, use an owned read inside a bounded scope, then dispose
it. The provider decides what that identity may do.

Choose [Infisical](docs/public/providers/infisical.md) or
[Azure Key Vault](docs/public/providers/azure-key-vault.md) for runtime reads.
Add hosting, configuration export or administration only where needed.
See [adoption and trade-offs](docs/public/adoption-and-value.md) before choosing
an adapter.

## Quick Start

Install the SDK in [global.json](global.json). Run the offline example from
this checkout with synthetic material and no provider account.

```sh
dotnet restore SecretKit.slnx --locked-mode
dotnet run --project samples/QuickStart --configuration Release --no-restore
```

For a real read, use the [local packages](docs/public/local-packages.md)
and an authenticated `InfisicalConnection connection`. Supply the project,
environment, folder, key and cancellation token from your application.

```csharp
var scope = connection.CreateScope(projectId, environment, folder);
using var read = await scope.GetSecretAsync(key, cancellationToken);
int characterCount = read.Material.Use(static characters => characters.Length);
```

Use the span inside the callback. A required read throws on failure. For
optional reads, call `ReadAsync` and handle `Error.Code` explicitly. Only
`Absent` confirms absence. An Infisical 404 can also mean the caller lacks
access. See [getting started](docs/public/getting-started.md) and the
[breaking changes](docs/internal/releases/remediation-migration.md).

### Runnable examples

| Sample | Demonstrates |
| --- | --- |
| [QuickStart](samples/QuickStart/) | Portable reads and callback material access |
| [AspNetCore](samples/AspNetCore/) | Hosting registration and startup admission |
| [Worker](samples/Worker/) | Explicit worker composition |
| [ConfigurationReload](samples/ConfigurationReload/) | Generations and configuration replacement |
| [RuntimeConfiguration](samples/RuntimeConfiguration/) | Detailed consumer policy and ownership scenarios |
| [ProviderAssessment](samples/ProviderAssessment/) | Runtime authority versus administrative visibility |
| [Infisical.OperatorWorkflow](samples/Infisical.OperatorWorkflow/) | Universal Auth, value-free review, receipt-preserving bulk apply and explicit sign-out |

Package installation and recovery harnesses live under [tests/PackageQualification](tests/PackageQualification/) — a console reader/writer, a Generic Host worker and a loopback-only web host — separate from onboarding. Their controlled process and HTTP observations are not native qualification. See [demos and recovery](docs/public/demos-and-recovery.md).

## Packages

Nine packages, separately selected. There is no umbrella dependency, and a package reference grants no provider authority.

| Package | Use it for | Depends on |
| --- | --- | --- |
| [SecretKit.Core](src/SecretKit.Core/README.md) | BCL-only reads, outcomes, material ownership and mutation evidence | — |
| [SecretKit.Infisical](src/SecretKit.Infisical/README.md) | Infisical runtime reads, authentication and supported native lifecycle operations | Core |
| [SecretKit.Extensions.Hosting](src/SecretKit.Extensions.Hosting/README.md) | Provider-neutral HTTP pipelines and opt-in read retry | Core |
| [SecretKit.Extensions.Hosting.Infisical](src/SecretKit.Extensions.Hosting.Infisical/README.md) | Options, keyed DI, explicit startup admission and health integration | Core, Hosting, Infisical |
| [SecretKit.Extensions.Configuration](src/SecretKit.Extensions.Configuration/README.md) | Local generations, leased client activation and deliberate configuration export | Core |
| [SecretKit.AzureKeyVault](src/SecretKit.AzureKeyVault/README.md) | Direct Azure Key Vault secret data-plane access | Core |
| [SecretKit.Extensions.Hosting.AzureKeyVault](src/SecretKit.Extensions.Hosting.AzureKeyVault/README.md) | Explicit Azure Key Vault DI registration and local health checks | Core, AzureKeyVault |
| [SecretKit.Infisical.Management](src/SecretKit.Infisical.Management/README.md) | Separately authorized Infisical administration | Infisical |
| [SecretKit.AzureKeyVault.Management](src/SecretKit.AzureKeyVault.Management/README.md) | Separately authorized Azure administration and audit access | Core |

## Architecture

Core depends only on the BCL. References bind a provider-specific address
to the exact client authority. Equal addresses under different identities
remain separate. Inventory reports metadata. It grants no right to read values.
A mutation receipt records dispatch evidence even when a caller cancels.
Do not replay an uncertain write.

- [Core API](docs/public/core-api.md) explains outcomes and ownership.
- [Authentication and hosting](docs/public/authentication-and-hosting.md)
  covers keyed registration, deferred admission, renewal and shutdown.
- [Configuration and generations](src/SecretKit.Extensions.Configuration/README.md)
  explains local refresh and explicit plaintext export.
- [Project map](PROJECTS.md) lists the build, test and package owners.

## Provider Support

[Provider support](docs/public/provider-support.md) lists implemented
operations, evidence and gaps. Native lifecycle semantics stay provider-specific.
Management clients require separate authorization. SecretKit contains no
database driver and does not operate a vault or a deployment orchestrator.

## Security and Ownership

`SecretMaterial` owns at most 1 MiB of UTF-8 data. Disposal clears the owned
array. Callback snapshots are cleared on return or exception. Explicit exports,
HTTP headers and Azure SDK strings may remain in managed memory. The host owns
its transport customizations, diagnostics and the lifetime of exported data.

Read [security and ownership](docs/public/security-and-ownership.md) and the
[threat model](docs/internal/THREAT_MODEL.md). Report vulnerabilities privately
using [SECURITY.md](SECURITY.md). Keep credentials, values and coordinates
out of issues, logs and examples.

## Contributing

Follow [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md).
Include deterministic tests and identify the exact checks you ran.
An offline test, a package install and a live provider observation answer
different questions.

## Contributors

| Amir Akrari |
| :---: |
| <img src="https://github.com/amirakrari.png" width="200px" alt="Amir Akrari" /> |
| <a href="https://github.com/amirakrari"><img src="https://api.iconify.design/devicon:github.svg" width="25px"></a> <a href="https://bsky.app/profile/amirakrari.bsky.social"><img src="https://api.iconify.design/simple-icons:bluesky.svg" width="25px"></a> |

## Community & Support

Join the ISLAMU community on [Discord][discord-link] and [GitHub Discussions][github-discussions-link]; we follow the [Code of Conduct][code-of-conduct]. Report bugs and proposals via [issues][issues-link] with package, version and a minimal reproduction. Security: [SECURITY.md](SECURITY.md). Contact: [contact@openislamu.org][contact-email]. Privacy: [privacy policy][privacy-policy-link].

**Sponsors:** [monthly][stripe-monthly-link] · [one-time][stripe-oneoff-link] · corporate inquiries [contact@openislamu.org][contact-email]. **In-kind:** GitBook, Sonar Gitar. **Tools:** CodeRabbit, Codecov, Socket.dev, Imgbot, Coverity, SonarQube Cloud. **Thanks to:** .NET, Microsoft.Extensions, Azure SDK for .NET, Infisical, TUnit, GitHub Actions, Shields.io. **Sustainability:** ISLAMU is built by one person on personal time and funds; ISLAMU (ASBL en formation) is becoming the steward.

## ISLAMU Solutions

- [ISLAMU Event][event-repo-link]: Event Platform & Management System.
- [ISLAMU Configurator][configurator-repo-link]: Universal, Offline-first Software Configuration Assistant.
- [I-VSD][ivsd-repo-link]: Islamic Value Sensitive Design: A Framework for Provider-Mediated Software Solutions
- [SecretKit][secretkit-repo-link]: Unified secret management SDK for .NET
- [ISLAMU Control Plane][control-plane-repo-link]: Open-source operator platform and fleet orchestrator for the ISLAMU self-hosted software family (in development).
- [ISLAMU PaaSKit][paaskit-repo-link]: PaaS adapter library for ISLAMU Control Plane (in development).

## License and Provenance

Released under the [MIT License](LICENSE). Copyright (c) 2026 ISLAMU. Dependencies and generated artifacts retain their own terms; resolved versions, licenses and provenance records live in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). The ISLAMU logo files under `assets/images/adopters/ISLAMU/` carry their own [license](assets/images/adopters/ISLAMU/LICENSE.md): CC BY 4.0, with no trademark rights in the ISLAMU name or logos granted. Contributions must be original material licensable under MIT — SecretKit does not import Event's AGPL license or Configurator's implementation, does not copy vendor code, tests or expressive schemas, and designs from supported public-interface facts with repository-native structure.
<!-- LINK GROUP -->

[back-to-top]: https://img.shields.io/badge/-BACK_TO_TOP-151515?style=flat-square
[back-to-top-link]: #readme-top

[ci-link]: https://github.com/islamu-ngo/SecretKit/actions/workflows/verify.yml
[ci-shield]: https://img.shields.io/github/actions/workflow/status/islamu-ngo/SecretKit/verify.yml?branch=main&logo=github&style=flat-square
[license-link]: LICENSE
[license-shield]: https://img.shields.io/github/license/islamu-ngo/SecretKit?color=1BC47D&style=flat-square
[dotnet-link]: https://dotnet.microsoft.com
[dotnet-shield]: https://img.shields.io/badge/.NET-10.0-512BD4?style=flat-square&logo=dotnet&logoColor=white
[packages-shield]: https://img.shields.io/badge/packages-9-0EA5E9?style=flat-square
[status-shield]: https://img.shields.io/badge/status-development_preview-F59E0B?style=flat-square
[commit-link]: https://github.com/islamu-ngo/SecretKit/commits/main
[commit-shield]: https://img.shields.io/github/last-commit/islamu-ngo/SecretKit?style=flat-square
[discord-link]: https://discord.gg/wrkY824Yv5
[discord-shield]: https://img.shields.io/discord/1357505436479131668?color=%237289da&label=Discord&logo=discord&logoColor=%237289da&style=flat-square
[issues-link]: https://github.com/islamu-ngo/SecretKit/issues/new/choose
[github-discussions-link]: https://github.com/islamu-ngo/SecretKit/discussions
[code-of-conduct]: CODE_OF_CONDUCT.md
[contact-email]: mailto:contact@openislamu.org
[privacy-policy-link]: https://openislamu.org/privacy
[islamu-org-link]: https://github.com/islamu-ngo
[event-repo-link]: https://github.com/islamu-ngo/Event
[configurator-repo-link]: https://github.com/islamu-ngo/Configurator
[ivsd-repo-link]: https://github.com/islamu-ngo/Islamic-Value-Sensitive-Design
[secretkit-repo-link]: https://github.com/islamu-ngo/SecretKit
[control-plane-repo-link]: https://github.com/islamu-ngo/Event-Control-Plane
[paaskit-repo-link]: https://github.com/islamu-ngo/PaaSKit

[stripe-monthly-link]: https://donate.stripe.com/bJeeVeesc9kIdpCbMPaR201
[stripe-oneoff-link]: https://donate.stripe.com/14A6oIesc0Oc2KYg35aR200
