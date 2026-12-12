# Repository C# readability checks

The compiler loads `SecretKit.CodeStyle.Analyzers` through the repository build.
The separate `SecretKit.CodeStyle.CodeFixes` assembly needs Roslyn Workspaces
and is intended for code-action hosts. Both target `netstandard2.0` and link
[ArgumentBinding.cs](ArgumentBinding.cs). Neither project is packable.

| Rule | When it reports | Action |
| --- | --- | --- |
| SK0001 | A positional Boolean literal in a method or constructor with more than one parameter, excluding an extension receiver | Name the argument |
| SK0002 | A positional `null`, `default` or `default(T)` next to another explicit placeholder | Name the argument |
| SK0003 | A positional value other than a null or default placeholder beside an argument with the same bound parameter type, unless the identifier or member already states the parameter name | Name the argument |
| SK0004 | An in-position label repeats the identifier passed as its value, and removing repeated labels preserves overload selection | Remove the label |
| SK0005 | A positional record class or record struct has five parameters, three Boolean parameters, or three consecutive nullable or optional primitives, including strings | Review the record and its invariants manually |
| SK0006 | Two same-type arguments appear reversed by identifier or member name, even across intervening parameters | Check the authority, intent and tests before editing |

Each threshold is inclusive. Name comparisons for SK0003 and SK0006 ignore
case. SK0004 requires an exact match and skips reordered calls. A suspected
swap suppresses **all** automatic naming actions for its call. The diagnostic
includes the second argument as an additional location.

The analyzer skips generated code and unbound calls. Expression trees and
expanded `params` calls skip naming diagnostics, while their explicit fixed
arguments remain eligible for swap review. SK0003 also recognizes standard
framework conventions for `string.Equals`, `StringComparer.Equals`,
`object.Equals`, `object.ReferenceEquals`, `string.Concat`, `Path.Combine`,
`Path.Join` and `ArgumentException` with `nameof` for `paramName`. Local
methods with those spellings receive the usual checks.

The code fixes preserve argument order and check the selected method after
[speculative binding](https://learn.microsoft.com/en-us/dotnet/api/microsoft.codeanalysis.csharp.csharpextensions.getspeculativesymbolinfo?view=roslyn-dotnet-5.0.0).
Removing several labels can change overload resolution even when each
individual removal appears safe. SK0004 checks the combined edit before
offering any removals. Keep the compiler project free of Workspaces references
to satisfy [RS1038](https://github.com/dotnet/roslyn/blob/main/docs/roslyn-analyzers/rules/RS1038.md).

## Focused verification

Run from the repository root. After restore, the Roslyn fixtures run entirely
in memory against local runtime assemblies. The tests exercise diagnostics,
code actions and Fix All through Roslyn.

```bash
project=tests/SecretKit.CodeStyle.Analyzers.Tests/SecretKit.CodeStyle.Analyzers.Tests.csproj
dotnet restore "$project" --locked-mode
dotnet build "$project" -c Release --no-restore -warnaserror
dotnet test --project "$project" -c Release --no-build --treenode-filter '/*/*/ReadabilityTests/*' --minimum-expected-tests 76 --zero-tests-policy strict
```

## Build and test dependencies

The [repository notice](../../THIRD-PARTY-NOTICES.md#repository-verification-tools)
and the three NuGet lockfiles record the dependency boundary. NuGet.org
metadata for the pinned Roslyn 5.0.0 compiler and Workspaces packages identifies
[dotnet/roslyn at 6c4a46a](https://github.com/dotnet/roslyn/tree/6c4a46a31302167b425d5e0a31ea83c9a9aa1d09).
Microsoft.CodeAnalysis.Analyzers 3.11.0 identifies commit
`f2384e61845314d0e8ad74cc0fe67d1bd4e9f102`. Both declare MIT. Retain the
bundled third-party notices when redistributing tools.

The initial tool and test lockfiles resolve 39 external package versions.
Thirty-six declare MIT in their package metadata. NETStandard.Library 2.0.3
ships an MIT `LICENSE.TXT`. Microsoft.NETCore.Platforms 1.1.0 and
Microsoft.Testing.Extensions.CodeCoverage 18.12.0 include Microsoft .NET
Library terms in `dotnet_library_license.txt` and `License.txt` respectively.
These packages are confined to development and verification. Recheck the
resolved licenses and bundled notices when updating the locks.
