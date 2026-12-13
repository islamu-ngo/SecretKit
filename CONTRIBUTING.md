# Contributing to ISLAMU SecretKit

Help improve the SDK with focused changes, reproducible evidence, and clear support boundaries. The immediate priority is [Infisical-first local readiness](docs/internal/INFISICAL_LOCAL_READINESS.md); Azure and selected administration remain retained work. Participation follows [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Before you start

- Read the [current preview](docs/public/current-preview.md) and [scope](docs/public/scope-and-orchestration.md). Planned native operations are not all implemented or live-verified.
- Use the [local package guide](docs/public/local-packages.md) for evaluation before public publication. Keep application policy and application-specific contracts outside shipped packages; no Event integration is implied.
- Follow the [accepted catalog-removal decision](docs/public/connector-scope-decision.md). Third-party app-connection/sync administration is outside current product scope; legitimate retained administration and native SQL rotation features are not removed merely because they reference connections. Frozen Infisical research is not current admission. Local removal checks passed; see the accepted scope decision for evidence.
- Use [issues](https://github.com/islamu-ngo/SecretKit/issues/new/choose) for ordinary bugs and proposals. Discuss package/API changes, new dependencies, and broad refactors before investing in them.
- Report security vulnerabilities privately through [SECURITY.md](SECURITY.md), including fixes discovered in forks.
- Check [PROJECTS.md](PROJECTS.md) for the owner and tests of your change, then [AGENTS.md](AGENTS.md) for the invariants.

## Local development

Install the SDK pinned in [global.json](global.json). Run commands from the SecretKit checkout:

```bash
bash eng/check-projects.sh
dotnet restore SecretKit.slnx --locked-mode
dotnet build SecretKit.slnx --configuration Release --no-restore
dotnet run --project samples/RuntimeConfiguration --configuration Release --no-build
dotnet run --project samples/ProviderAssessment --configuration Release --no-build
```

Both commands above run offline. AspNetCore and Worker use configured Infisical
identities and can contact the provider. Build them without credentials for local
checks. See [sample prerequisites](PROJECTS.md#samples-and-tools).

For authorized live Infisical work, follow the
[provisioning guide](docs/internal/LIVE_INFISICAL_PROVISIONING.md).
The [LiveProvisioner](tools/SecretKit.LiveProvisioner/) uses the private
clone-root `.env` described by [`.env.example`](.env.example);
[local Podman scripts](eng/live-infisical/) provide a disposable loopback sandbox.
Select remote authority explicitly and retain entitlement failures as open gates.

## Ways to contribute

**Non-technical:** report bugs, suggest features, improve public documentation, spread the word in your community.

**Technical:** fix bugs and implement features, add deterministic tests through the affected public seam, measure and document provider support honestly, improve samples and operator tooling.

## Make a focused change

Keep Core BCL-only and provider-native features typed. Preserve explicit identity selection, material ownership, cancellation, bounded responses, and mutation uncertainty. Do not introduce hidden workers, principal fallback, mutation replay, or plaintext logging.

For behavioral changes, add a deterministic test through the affected public seam. Use event barriers and injected time for asynchronous behavior. Do not mirror mock calls or use sleeps. Documentation-only changes need link, formatting, and command/path checks rather than SDK test sweeps.

Keep public usage guidance and internal contracts consistent. Label proposed behavior, implemented subsets, offline evidence, and live conformance separately. Never include real credentials, values, sensitive coordinates, or personal data in examples, fixtures, logs, or attachments.

## Verification and pull requests

Review the [threat model](docs/internal/THREAT_MODEL.md) when changing custody,
identity, transport, diagnostics, deployment or provider effects. Update the
affected boundary, failure mode, deterministic regression test and remaining
risks. Record which observations require separate provider authorization.

Use the [project checks](PROJECTS.md) for analyzer and architecture tests,
generator determinism, ordinary coverage, offline conformance, mutation,
dependency audit, installed consumers, SPDX and Linux x64 native probes.
Run `bash eng/check-docs.sh` and `bash eng/scan-secrets.sh` before handoff.
Explain any omitted checks. Update reviewed API baselines and the
[migration guide](docs/internal/releases/remediation-migration.md) together.
Signing and publication belong to the [release owner](docs/internal/releases/PUBLICATION_PROTOCOL.md).

Run from the SecretKit repository root with the SDK pinned in [global.json](global.json). Restore and rebuild first when inputs changed.

```bash
dotnet restore SecretKit.slnx --locked-mode
dotnet build SecretKit.slnx --configuration Release --no-restore
dotnet test --solution SecretKit.slnx --configuration Release --no-build
dotnet format SecretKit.slnx --verify-no-changes --verbosity quiet
dotnet pack SecretKit.slnx --configuration Release --no-build --output artifacts/packages
```

These commands build local artifacts; they do not publish a release. The full matrix, focused inner loops and release-tool lanes are owned by [AGENTS.md](AGENTS.md) and [PROJECTS.md](PROJECTS.md); they never replace the full SDK exit checks.

Restore and rebuild first when inputs changed. Use [PROJECTS.md](PROJECTS.md) for focused inner-loop tests; the full repository checks remain the SDK handoff baseline. Regenerate dependency locks through package tooling and review the resolved graph and notices.

Open a pull request describing the problem, resulting behavior, affected packages, and actual verification. Include omissions and remaining provider/platform gates. Follow the [pull request template](.github/PULL_REQUEST_TEMPLATE.md). Disclose AI assistance and understand every submitted change. Do not submit unrelated formatting or cleanup.

Live verification requires an owned or explicitly authorized environment and separately selected identities. Offline success does not authorize remote writes or establish entitlements. Packing is local evaluation; release publication has separate approval and verification gates.

## Licensing and provenance

Submit original material you can license under [MIT](LICENSE), and retain attribution and third-party notices. SecretKit does not import Event's AGPL license, CLA automation, or Configurator's implementation. Do not copy vendor code, tests, or expressive schemas; use supported public-interface facts with repository-native design.

Dependency and generated-artifact changes must preserve their owning tool, generated locks, and [provenance records](THIRD-PARTY-NOTICES.md). See [delivery and maintenance](docs/internal/DELIVERY_AND_MAINTENANCE.md) for admission and distribution gates.
