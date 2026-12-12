# Offline SDK measurements

Run from the SecretKit checkout with the pinned SDK.

```sh
dotnet restore tests/Benchmarks/SecretKit.Benchmarks/Remediation --locked-mode
dotnet run --project tests/Benchmarks/SecretKit.Benchmarks/Remediation -c Release --no-restore
```

Reports are written under `artifacts/benchmarks/`.
The in-process transport serves synthetic responses and never opens a socket.
The byte count is the ASCII value length for read, single-key snapshot refresh
and acquisition, and update with a fresh receipt. Inventory scans a single
value-free row with a comment of that length. Wire envelopes have a separate
2 MiB limit. A failed operation or incomplete benchmark matrix fails the run.

The first twelve lines sample process-wide pinned object heap (POH) size
immediately before and after a forced full collection following a warmed
operation. The fixture stays alive during the collection. These sizes include
fragmentation and any unrelated pinned objects. They cannot establish peak
memory or erasure. BenchmarkDotNet separately measures throughput and managed
allocation per operation. The short in-process run is exploratory and has no
performance threshold. Compare only under controlled, comparable host load.

## Tool provenance

This standalone nonpackable project keeps BenchmarkDotNet 0.15.8 private.
The ordinary runner and the installed-package consumer retain their existing
dependency graphs. [NuGet metadata](https://www.nuget.org/packages/BenchmarkDotNet/0.15.8)
identifies the .NET Foundation and contributors, MIT, revision
`1e8238ef6c08e18821edae83ac8d6b0a2bb1bb98`. The [generated lock](packages.lock.json)
records exact package versions, hashes and dependency edges from nuget.org.
Of 25 restored NuGet packages, 23 declare MIT by expression. CommandLineParser
2.9.1 and Microsoft.DotNet.PlatformAbstractions 3.1.6 supply MIT text in
`License.md` and `LICENSE.TXT` respectively. This review covers local tool use.
Do not distribute benchmark outputs or tool binaries with the SDK.
Run `dotnet package list --project tests/Benchmarks/SecretKit.Benchmarks/Remediation --include-transitive --vulnerable`
when reviewing updates.
