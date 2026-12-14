<a name="readme-top"></a>

<div align="center">

<img src="assets/images/adopters/ISLAMU/islamu-logo-text-only-v2.png" alt="ISLAMU logo" width="200" />

# ISLAMU SecretKit

**Secrets your .NET application holds on purpose — never by accident.**

.NET 10 libraries for explicit, disposable secret access through Infisical and Azure Key Vault.

**No ambient credentials · No hidden cache · No mutation replay**

> 🚧 **Development preview — not ready for production, not publicly published, and APIs may break.** Local tests and packages do not establish live provider conformance. Read the [current preview](docs/public/current-preview.md) before adopting an operation.

![Credential-free verification][ci-shield]
[![GitHub License][license-shield]][license-link]
[![.NET 10][dotnet-shield]][dotnet-link]
[![Packages][packages-shield]](#packages)
[![Status][status-shield]](#about-secretkit)
[![GitHub Last Commit][commit-shield]][commit-link]
[![GitHub Contributors][contributors-shield]][contributors-link]
[![GitHub Discussions][discussions-shield]][github-discussions-link]
[![Discord][discord-shield]][discord-link]
[![Documentation][docs-shield]][official-docs-link]
[![Donate via Stripe][stripe-shield]][stripe-donation-link]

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

## ✨ What SecretKit Provides

### Application developers

- **🔍 Explicit secret reads:** Open a provider scope, read into an owned `SecretMaterial`, and dispose it deterministically
- **🧩 Owned material:** At most 1 MiB of UTF-8 per material; disposal clears the owned array; callback snapshots are cleared on return or exception
- **✅ Required or optional reads:** `GetSecretAsync` throws on failure; `ReadAsync` returns an outcome you inspect explicitly
- **💳 No ambient credentials:** A package reference grants no provider authority; references bind a provider address to the exact client authority
- **🤖 Clear absence semantics:** Only `Absent` confirms absence; a 404 can also mean the caller lacks access

### Host and configuration authors

- **📅 Hosting integration:** Provider-neutral HTTP pipelines, opt-in read retry, keyed DI, deferred startup admission and health checks
- **📊 Configuration generations:** Local refresh, leased client activation and deliberate plaintext export only where you opt in
- **👥 Team-friendly composition:** Explicit worker composition and hosting registration without hidden global state
- **🧩 Custom fields and forms:** Consumer policy, ownership scenarios and recovery harnesses documented and testable

### SDK and platform maintainers

- **🆓 100% MIT licensed:** No feature paywalls, telemetry traps or enterprise tiers
- **⚡ BCL-only Core:** `SecretKit.Core` depends only on the BCL; provider specifics stay in their own packages
- **🔄 Separately authorized administration:** Management clients require their own authorization and never reuse runtime identity
- **🛡️ Fail-closed security:** Mutation receipts record dispatch evidence even on cancellation; never replay an uncertain write
- **🔧 Clean architecture:** Domain behaviour stays separate from transport and persistence; repository/entity mapping follows target conventions
- **📦 Nine independently selected packages:** No umbrella dependency; reference only what you need

---

## 🚀 Installation & Packages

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

### Packages

For the [Infisical Free preview](docs/public/provider-support.md#infisical-free-prerelease-scope),
start with the [offline console example](src/SecretKit.Infisical/README.md).
The five-package prerelease remains unpublished pending independent qualification.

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

---

## 🏗️ Architecture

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

---

<a id="provider-support"></a>

## 🛡️ Provider Support

[Provider support](docs/public/provider-support.md) lists implemented
operations, evidence and gaps. Native lifecycle semantics stay provider-specific.
Management clients require separate authorization. SecretKit contains no
database driver and does not operate a vault or a deployment orchestrator.

---

<a id="security-and-ownership"></a>

## 🔐 Security and Ownership

`SecretMaterial` owns at most 1 MiB of UTF-8 data. Disposal clears the owned
array. Callback snapshots are cleared on return or exception. Explicit exports,
HTTP headers and Azure SDK strings may remain in managed memory. The host owns
its transport customizations, diagnostics and the lifetime of exported data.

Read [security and ownership](docs/public/security-and-ownership.md) and the
[threat model](docs/internal/THREAT_MODEL.md). Report vulnerabilities privately
using [SECURITY.md](SECURITY.md). Keep credentials, values and coordinates
out of issues, logs and examples.

---

## 🛡️ Security Disclosure

If you discover a security vulnerability in ISLAMU SecretKit, please report it responsibly instead of opening a public issue. We take all legitimate reports seriously and will investigate them promptly. See the [Security Policy][security-policy] for more info.

To disclose any security issues, please email us at [security@openislamu.org][security-email].

### Security fixes from forks

If you maintain a fork of ISLAMU SecretKit and discover or fix a security vulnerability, please report it privately first using the process in our Security Policy instead of opening a public issue or public pull request before coordination.

We are grateful for security fixes from forks. Contributions must be original material licensable under MIT, as described in [CONTRIBUTING.md](CONTRIBUTING.md).

If you cannot or do not want to sign the CLA, you can still help by privately sharing the vulnerability details, affected versions, reproduction steps, and the general remediation approach. The ISLAMU maintainers may then implement an independent fix.

---

## Roadmap

The roadmap is tracked in [Core scope and roadmap][core-scope-roadmap-link]. Use it to follow planned work, scope decisions and deferred capabilities.

---

<a id="contributing"></a>

## 🤝 Contributing

There are many ways you can contribute to ISLAMU SecretKit:

**Non-Technical:**
- 🐛 [Report bugs][github-issues-link]
- 💡 [Suggest features][github-issues-link]
- 📖 [Improve Public Documentation](docs/public/README.md)
- 🌐 [Translate UI/docs via Weblate](https://hosted.weblate.org/)
- 📣 Spread the word in your community

**Technical:**
- 💻 Fix bugs & implement features
- 🧪 Author invariant-breaker test suites
- 📊 Profile & optimize .NET allocations
- 🎨 Enhance sample applications

Follow [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md).
Include deterministic tests and identify the exact checks you ran.
An offline test, a package install and a live provider observation answer
different questions.

### Contributor Onboarding Path
1. Review our [Contribution Guidelines](CONTRIBUTING.md) and [Local Getting Started](docs/public/getting-started.md).
2. Read the [Developer Guide](docs/internal/README.md) for the mental model and coding patterns.
3. Check the authoritative [SDK architecture](docs/internal/SDK_ARCHITECTURE.md) and [runtime contracts](docs/internal/RUNTIME_CONTRACTS.md).
4. AI-assisted coding agents must strictly follow [`AGENTS.md`](AGENTS.md).


---

<a id="quick-start"></a>

## Quick Start (For Developers & Contributors)

For local development and code contribution, restore and build the solution:

```bash
git clone https://github.com/islamu-ngo/SecretKit.git
cd SecretKit
dotnet restore SecretKit.slnx --locked-mode
dotnet build SecretKit.slnx --configuration Release --no-restore
```

Run the offline test suite:

```bash
dotnet test SecretKit.slnx --configuration Release --no-build
```

### Contributor Onboarding Path
1. Review our [Contribution Guidelines](CONTRIBUTING.md) and [Local Getting Started](docs/public/getting-started.md).
2. Read the [internal documentation index](docs/internal/README.md) for the mental model and coding patterns.
3. Check the authoritative [SDK architecture](docs/internal/SDK_ARCHITECTURE.md) and [runtime contracts](docs/internal/RUNTIME_CONTRACTS.md).
4. AI-assisted coding agents must strictly follow [`AGENTS.md`](AGENTS.md).

---

## 📚 Documentation: Public Guides vs. Internal Specifications

ISLAMU SecretKit maintains a deliberate separation between **Public Adopter Documentation** (consumer perspective) and **Internal Engineering Specifications** (developer/contributor perspective):

### 🌐 1. Public Adopter Documentation

> 📖 **Public guides:** See [`docs/public/`](docs/public/) for consumer-facing guides:

* **[Getting started](docs/public/getting-started.md)** — First read and package installation.
* **[Core API](docs/public/core-api.md)** — Outcomes and ownership.
* **[Provider support](docs/public/provider-support.md)** — Implemented operations, evidence and gaps.
* **[Security and ownership](docs/public/security-and-ownership.md)** — Material ownership and disposal.
* **[Authentication and hosting](docs/public/authentication-and-hosting.md)** — Keyed registration, admission and shutdown.
* **[Configuration and runtime](docs/public/configuration-and-runtime.md)** — Generations and explicit export.
* **[Adoption and value](docs/public/adoption-and-value.md)** — Trade-offs before choosing an adapter.
* **[Current preview](docs/public/current-preview.md)** — Preview status and breaking changes.

---

### 🛠️ 2. Internal Engineering Specifications (For Developers & Contributors)

For developers contributing code, architecture reviewers, and AI agents, use the authoritative in-repository specifications in [`docs/internal/`](docs/internal/README.md):

| Engineering Concern | Authoritative In-Repository Markdown File | What You Will Learn |
|---|---|---|
| **Developer Mental Model** | [`docs/internal/README.md`](docs/internal/README.md) | Internal documentation index and task routing. |
| **SDK Architecture** | [`docs/internal/SDK_ARCHITECTURE.md`](docs/internal/SDK_ARCHITECTURE.md) | Nine packages, inward dependencies, BCL-only Core. |
| **Runtime Contracts** | [`docs/internal/RUNTIME_CONTRACTS.md`](docs/internal/RUNTIME_CONTRACTS.md) | Material, generations, receipts, cancellation, transports. |
| **Core Scope & Roadmap** | [`docs/internal/CORE_SCOPE_AND_ROADMAP.md`](docs/internal/CORE_SCOPE_AND_ROADMAP.md) | Core-first scope and deferred orchestration. |
| **Positioning & Strategy** | [`docs/internal/POSITIONING_AND_STRATEGY.md`](docs/internal/POSITIONING_AND_STRATEGY.md) | Value proposition and strategic options. |
| **Security & Threat Model** | [`docs/internal/THREAT_MODEL.md`](docs/internal/THREAT_MODEL.md) | Fail-closed auth boundaries and isolation. |
| **AI Agent Contribution Contract** | [`AGENTS.md`](AGENTS.md) | Contribution contract and agent guardrails. |
| **Full Internal Specs Index** | [`docs/internal/README.md`](docs/internal/README.md) | Master index of internal technical specifications. |

---

## 🏗️ Technology Stack

| Layer | Technology |
|---|---|
| Runtime | .NET 10 |
| Architecture | Clean Architecture, native CQS where applicable |
| API | ASP.NET Core hosting integration, REST where exposed |
| Data | No database driver; provider-native data planes only |
| Auth | Provider-native authentication (Universal Auth, Azure credentials) |
| Secrets | Environment variables and provider abstractions |
| Observability | Serilog, OpenTelemetry where hosted |
| Deployment | NuGet packages, .NET Aspire samples |
| Tests | TUnit, integration and architecture tests |

---

## 🛡️ Enterprise Security & Compliance

Security and privacy fail closed at every layer:

- **🔐 Authentication:** Provider-native authentication via Infisical Universal Auth or Azure credentials — see [Authentication and hosting](docs/public/authentication-and-hosting.md).
- **🛡️ Authorization:** Fine-grained, separately authorized management clients — see [Provider support](docs/public/provider-support.md).
- **🏢 Multi-tenancy:** Ambient query filters and identity separation are host-owned; SDK keeps identities distinct.
- **🗄️ Privacy erasure:** Host-owned; SDK does not retain values beyond the read scope.
- **🗝️ Secrets management:** Centralized secret delivery via provider abstractions — see [Security and ownership](docs/public/security-and-ownership.md).

---

## Community

Join the ISLAMU community on [Discord][discord-link] and our [GitHub Discussions][github-discussions-link]. We follow a [Code of Conduct][code-of-conduct] in all our community channels.

Feel free to ask questions, report bugs, participate in discussions, share ideas, request features, or showcase. We would love to hear from you.

> Give us a Star ⭐️

---

## Contributors

### Core Maintainer

| Amir Akrari |
| :---: |
| <img src="https://github.com/amirakrari.png" width="200px" alt="Amir Akrari" /> |
| <a href="https://github.com/amirakrari"><img src="https://api.iconify.design/devicon:github.svg" width="25px"></a> <a href="https://bsky.app/profile/amirakrari.bsky.social"><img src="https://api.iconify.design/simple-icons:bluesky.svg" width="25px"></a> |

I am deeply grateful to all our amazing contributors.

[![Contributors Image][contributors-image]][contributors-link]

---

## 💖 Sponsors

Support ISLAMU SecretKit's ongoing development, infrastructure, and open-source mission by becoming a financial sponsor.

* **Monthly Support :** [👉 Support Monthly via Stripe][stripe-monthly-link]

* **One-Time Contribution:** [👉 Donate Once via Stripe][stripe-oneoff-link]

> 💼 To discuss corporate sponsorship, custom invoicing, or enterprise partnerships, email us at [contact@openislamu.org][contact-email].

---

## 🤝 In-Kind Supporters

Special thanks to the organizations providing free tooling, infrastructure, and licenses to support ISLAMU SecretKit's open-source development:

currently none.

> If your organization would like to support ISLAMU SecretKit with in-kind tooling, infrastructure, or software licenses, please reach out to us at [contact@openislamu.org][contact-email].

---

## 🧰 Public-Repository Tools

We appreciate these generally available public-repository tools. They are not project-specific sponsorships.

- [CodeRabbit][coderabbit-link]: AI code reviews for pull requests.
- [Codecov][codecov-link]: Test coverage reporting.
- [Socket.dev][socket-link]: Dependency security analysis.
- [Imgbot][imgbot-link]: Automated image optimization.
- [Coverity][coverity-scan-link]: Static analysis code scanning you can trust.
- [SonarQube Cloud][sonarqube-cloud-link]: Code quality and security analysis.

---

## ISLAMU Solutions

- [ISLAMU Event][event-repo-link]: Event Platform & Management System.
- [ISLAMU Configurator][configurator-repo-link]: Universal, Offline-first Software Configuration Assistant.
- [I-VSD][ivsd-repo-link]: Islamic Value Sensitive Design: A Framework for Provider-Mediated Software Solutions
- [SecretKit][secretkit-repo-link]: Unified secret management SDK for .NET
- [ISLAMU Control Plane][control-plane-repo-link]: Open-source operator platform and fleet orchestrator for the ISLAMU self-hosted software family (in development).
- [ISLAMU PaaSKit][paaskit-repo-link]: PaaS adapter library for ISLAMU Control Plane (in development).

---

## 🙏 Acknowledgement

- [Microsoft .NET][dotnet-link]: The application runtime.
- [Microsoft.Extensions][microsoft-extensions-link]: Hosting, configuration and dependency injection.
- [Azure SDK for .NET][azure-sdk-link]: Azure Key Vault data-plane client.
- [Infisical][infisical-link]: Open source secret management platform.
- [TUnit][tunit-link]: Automated .NET tests.
- [GitHub Actions][github-actions-link]: Continuous integration.
- [Shields.io][shields-link]: Badges.

*A heartfelt thank you to every open-source author and maintainer whose work (direct or transitive) helps make this project possible.*

### Open-Source Libraries & Dependencies

Our codebase is enriched by community-crafted .NET libraries. For the complete, centrally managed dependency list and version pins, see [`Directory.Packages.props`](Directory.Packages.props).

---

## 🌱 Sustainability

ISLAMU is built by one person — **Amir Akrari** — entirely on personal free time and personal funds.

**ISLAMU (ASBL en formation)** (Association Sans But Lucratif — a non-profit association in formation in Belgium) is being established as the operational and legal steward of all ISLAMU open-source projects and charitable activities. Once formally registered with legal personality, ISLAMU ASBL will assume full legal stewardship.

### How ISLAMU sustains itself

ISLAMU will not offer its open-source software as a hosted SaaS. Instead, sustainability is built on:

- **Fundraising & Grants:** Crowdfunding campaigns, foundation grants, and public-interest funding for open-source digital infrastructure
- **Sponsorships:** Ranked sponsorship tiers — sponsors receive recognition and visibility; every euro goes back into the non-profit
- **Official Partnerships:** Organizations that want to offer ISLAMU software as a hosted service can become **Official ISLAMU Partners**.
- **Consultation & Support** — professional consulting around ISLAMU software deployment, customization, and integration

If you are a company or institution that wants to support this work, reach out at [contact@openislamu.org][contact-email] or start a conversation in our [Discord][discord-link].

---

## 📞 Contact

For any question or problem reporting, please consider opening a [new issue][github-issues-link] or send an email to [contact@openislamu.org][contact-email] or create a new post in our [Discord Server][discord-link].

## Privacy Policy

You can find details [here][privacy-policy-link].

---

## 📄 License & Ecosystem Architecture

This project is licensed under the terms of [MIT License][license-link].

### 🌐 The Three-Pillar Ecosystem

ISLAMU SecretKit operates on a transparent model designed for universal community parity and sustainable open-source governance:

1. **Community Commons (`MIT`):** 100% Free & Open Source for everyone.
2. **Organizational-Use License:** For any organization seeking terms other than `MIT` — see ISLAMU licensing guidance.
3. **Official Partner Program:** For certified agencies, hosters, and integrators.

For inbound contributor terms and cross-project open-source reuse boundaries, see [CONTRIBUTING.md](CONTRIBUTING.md).

### Standalone Core And Optional Services

The minimum operational unit is the `SecretKit.Core` package: BCL-only reads, outcomes, material ownership and mutation evidence. Provider packages, hosting, configuration and management are optional capabilities, not requirements of the core. A package reference grants no provider authority.

The MIT license applies only to material that ISLAMU owns or is authorized to license. Third-party libraries, container images, services, datasets, fonts, and other assets retain their respective licenses, public-domain status, and other applicable terms. Resolved versions, licenses and provenance records live in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

<div align="right">

[![][back-to-top]][back-to-top-link]

</div>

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
[contributors-shield]: https://img.shields.io/github/contributors/islamu-ngo/SecretKit?color=594ae2&style=flat-square
[contributors-link]: https://github.com/islamu-ngo/SecretKit/graphs/contributors
[discussions-shield]: https://img.shields.io/github/discussions/islamu-ngo/SecretKit?color=594ae2&style=flat-square
[github-discussions-link]: https://github.com/islamu-ngo/SecretKit/discussions
[discord-link]: https://discord.gg/wrkY824Yv5
[discord-shield]: https://img.shields.io/discord/1357505436479131668?color=%237289da&label=Discord&logo=discord&logoColor=%237289da&style=flat-square
[issues-link]: https://github.com/islamu-ngo/SecretKit/issues/new/choose
[code-of-conduct]: CODE_OF_CONDUCT.md
[contact-email]: mailto:contact@openislamu.org
[privacy-policy-link]: https://openislamu.org/privacy
[docs-shield]: https://img.shields.io/badge/Docs-Repository-3884FF?style=flat-square&logo=github&logoColor=white
[official-docs-link]: docs/public/README.md
[stripe-shield]: https://img.shields.io/badge/Donate-Stripe-635BFF?style=flat-square&logo=stripe&logoColor=white
[stripe-donation-link]: https://donate.stripe.com/bJeeVeesc9kIdpCbMPaR201

[event-repo-link]: https://github.com/islamu-ngo/Event
[configurator-repo-link]: https://github.com/islamu-ngo/Configurator
[ivsd-repo-link]: https://github.com/islamu-ngo/Islamic-Value-Sensitive-Design
[secretkit-repo-link]: https://github.com/islamu-ngo/SecretKit
[control-plane-repo-link]: https://github.com/islamu-ngo/Event-Control-Plane
[paaskit-repo-link]: https://github.com/islamu-ngo/PaaSKit

[security-policy]: SECURITY.md
[security-email]: mailto:security@openislamu.org
[core-scope-roadmap-link]: docs/internal/CORE_SCOPE_AND_ROADMAP.md
[contributors-image]: https://contrib.rocks/image?repo=islamu-ngo/SecretKit
[contributors-link]: https://github.com/islamu-ngo/SecretKit/graphs/contributors

[stripe-monthly-link]: https://donate.stripe.com/bJeeVeesc9kIdpCbMPaR201
[stripe-oneoff-link]: https://donate.stripe.com/14A6oIesc0Oc2KYg35aR200

[microsoft-extensions-link]: https://learn.microsoft.com/dotnet/core/extensions/
[azure-sdk-link]: https://github.com/Azure/azure-sdk-for-net
[infisical-link]: https://infisical.com/
[tunit-link]: https://tunit.dev/
[github-actions-link]: https://github.com/features/actions
[shields-link]: https://shields.io/
[coderabbit-link]: https://www.coderabbit.ai/
[codecov-link]: https://about.codecov.io/
[socket-link]: https://socket.dev/
[imgbot-link]: https://imgbot.net/
[coverity-scan-link]: https://scan.coverity.com/
[sonarqube-cloud-link]: https://www.sonarsource.com/products/sonarqube/cloud/
