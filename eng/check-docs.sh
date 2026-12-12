#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
checker="$PWD/eng/CheckDocs.cs"

check_links() {
    RestoreSources="$scratch" NuGetAudit=false dotnet run --file "$checker" --artifacts-path "$scratch/tool"
}

if [[ ${1:-} == --self-test ]]; then
    cd "$scratch"
    mkdir guide
    printf '%s\n' '# Usage' '## Read & write' '## Usage' > guide/README.md
    printf '%s\n' 'ok' > ignored.md
    printf '%s\n' 'first' 'second' > sample.txt
    cat > README.md <<'MD'
# Home
[Read](guide/README.md#read--write) [Duplicate](guide/README.md#usage-1)
[Here](#home) [Folder](guide/) [External](https://example.invalid/)
[Range](sample.txt#L1-L2)
[target]: guide/README.md
`[Example](missing.md)`
~~~
[Sample](absent.md)
~~~
MD
    printf '%s\0' README.md guide/README.md sample.txt | check_links
    printf '%s\n' '[Broken](guide/README.md#unknown)' '[Ignored](ignored.md)' \
        '[Absent](missing.md)' '[Past end](sample.txt#L3)' >> README.md
    if printf '%s\0' README.md guide/README.md sample.txt | check_links > failures 2>&1; then
        exit 1
    fi
    test "$(grep -c 'broken link' failures)" = 4
    echo "Documentation link controls passed."
    exit 0
fi

git ls-files -co --exclude-standard -z | check_links
